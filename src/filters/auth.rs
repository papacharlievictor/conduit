use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::{ApiKeyConfig, AuthConfig, BasicAuthConfig, JwtConfig};
use crate::error::{ConduitError, Result};

/// JWT claims structure
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
    #[serde(default)]
    pub iat: usize,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub aud: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// Authentication filter supporting multiple auth methods
pub struct AuthFilter {
    config: AuthConfig,
    skip_patterns: Vec<Regex>,
}

impl AuthFilter {
    pub fn new(config: AuthConfig) -> Result<Self> {
        let skip_patterns = config
            .skip_paths
            .iter()
            .map(|p| {
                Regex::new(p).map_err(|e| {
                    ConduitError::Config(format!("Invalid skip path pattern '{}': {}", p, e))
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            config,
            skip_patterns,
        })
    }

    /// Check if the path should skip authentication
    fn should_skip(&self, path: &str) -> bool {
        self.skip_patterns.iter().any(|re| re.is_match(path))
    }

    /// Validate API key authentication
    fn validate_api_key(&self, ctx: &RequestContext) -> Option<(String, String)> {
        let api_keys = &self.config.api_keys;
        if !api_keys.enabled {
            return None;
        }

        let key = ctx.get_header(&api_keys.header_name)?;

        if let Some(entry) = api_keys.keys.get(key) {
            // Check route restrictions if any
            if !entry.allowed_routes.is_empty() {
                let path_allowed = entry
                    .allowed_routes
                    .iter()
                    .any(|route| ctx.path.starts_with(route));
                if !path_allowed {
                    return None;
                }
            }
            Some((entry.name.clone(), key.clone()))
        } else {
            None
        }
    }

    /// Validate JWT authentication
    fn validate_jwt(&self, ctx: &RequestContext) -> Option<Claims> {
        let jwt_config = self.config.jwt.as_ref()?;

        let auth_header = ctx.get_header(&jwt_config.header_name)?;

        // Extract token from "Bearer <token>" format
        let token = if auth_header.starts_with("Bearer ") {
            &auth_header[7..]
        } else {
            auth_header
        };

        let algorithm = match jwt_config.algorithm.as_str() {
            "HS256" => Algorithm::HS256,
            "HS384" => Algorithm::HS384,
            "HS512" => Algorithm::HS512,
            _ => {
                tracing::warn!(algorithm = %jwt_config.algorithm, "Unsupported JWT algorithm");
                return None;
            }
        };

        let mut validation = Validation::new(algorithm);

        if let Some(ref issuer) = jwt_config.issuer {
            validation.set_issuer(&[issuer]);
        }

        if let Some(ref audience) = jwt_config.audience {
            validation.set_audience(&[audience]);
        }

        let key = DecodingKey::from_secret(jwt_config.secret.as_bytes());

        match decode::<Claims>(token, &key, &validation) {
            Ok(token_data) => Some(token_data.claims),
            Err(e) => {
                tracing::debug!(error = %e, "JWT validation failed");
                None
            }
        }
    }

    /// Validate Basic authentication
    fn validate_basic(&self, ctx: &RequestContext) -> Option<String> {
        let basic_config = self.config.basic.as_ref()?;

        let auth_header = ctx.get_header("Authorization")?;

        if !auth_header.starts_with("Basic ") {
            return None;
        }

        let encoded = &auth_header[6..];
        let decoded = BASE64.decode(encoded).ok()?;
        let credentials = String::from_utf8(decoded).ok()?;

        let mut parts = credentials.splitn(2, ':');
        let username = parts.next()?;
        let password = parts.next()?;

        if let Some(stored_password) = basic_config.users.get(username) {
            if stored_password == password {
                return Some(username.to_string());
            }
        }

        None
    }

    /// Create an unauthorized response
    fn unauthorized_response(&self, message: &str) -> ResponseContext {
        let mut response = ResponseContext::error(401, message);

        // Add WWW-Authenticate header for Basic auth
        if self.config.basic.is_some() {
            let realm = self
                .config
                .basic
                .as_ref()
                .map(|b| b.realm.as_str())
                .unwrap_or("Restricted");
            response
                .headers
                .insert("WWW-Authenticate".to_string(), format!("Basic realm=\"{}\"", realm));
        }

        response
    }
}

#[async_trait]
impl Filter for AuthFilter {
    fn name(&self) -> &'static str {
        "auth"
    }

    fn should_process(&self, ctx: &RequestContext) -> bool {
        !self.should_skip(&ctx.path)
    }

    async fn on_request(&self, mut ctx: RequestContext) -> Result<FilterAction> {
        // Try API key authentication
        if let Some((name, key)) = self.validate_api_key(&ctx) {
            tracing::debug!(api_key_name = %name, "API key authentication successful");
            ctx.set_metadata("auth_type", "api_key".to_string());
            ctx.set_metadata("auth_identity", name);
            ctx.set_metadata("api_key", key);
            return Ok(FilterAction::Continue(ctx));
        }

        // Try JWT authentication
        if let Some(claims) = self.validate_jwt(&ctx) {
            tracing::debug!(subject = %claims.sub, "JWT authentication successful");
            ctx.set_metadata("auth_type", "jwt".to_string());
            ctx.set_metadata("auth_identity", claims.sub.clone());
            ctx.set_metadata("user_id", claims.sub);

            // Store extra claims
            if let Ok(extra_json) = serde_json::to_string(&claims.extra) {
                ctx.set_metadata("jwt_claims", extra_json);
            }

            return Ok(FilterAction::Continue(ctx));
        }

        // Try Basic authentication
        if let Some(username) = self.validate_basic(&ctx) {
            tracing::debug!(username = %username, "Basic authentication successful");
            ctx.set_metadata("auth_type", "basic".to_string());
            ctx.set_metadata("auth_identity", username.clone());
            ctx.set_metadata("user_id", username);
            return Ok(FilterAction::Continue(ctx));
        }

        // No valid authentication found
        tracing::warn!(
            request_id = %ctx.id,
            path = %ctx.path,
            "Authentication failed"
        );

        Ok(FilterAction::Respond(
            self.unauthorized_response("Authentication required"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    fn create_test_config() -> AuthConfig {
        let mut api_keys = HashMap::new();
        api_keys.insert(
            "test-key-123".to_string(),
            crate::config::ApiKeyEntry {
                name: "Test Key".to_string(),
                rate_limit: None,
                allowed_routes: vec![],
            },
        );
        api_keys.insert(
            "restricted-key".to_string(),
            crate::config::ApiKeyEntry {
                name: "Restricted Key".to_string(),
                rate_limit: Some(10),
                allowed_routes: vec!["/api/restricted".to_string()],
            },
        );

        AuthConfig {
            enabled: true,
            api_keys: ApiKeyConfig {
                enabled: true,
                header_name: "X-API-Key".to_string(),
                keys: api_keys,
            },
            jwt: Some(JwtConfig {
                secret: "test-secret-key-for-jwt".to_string(),
                algorithm: "HS256".to_string(),
                header_name: "Authorization".to_string(),
                issuer: Some("test-issuer".to_string()),
                audience: None,
            }),
            basic: Some(BasicAuthConfig {
                users: HashMap::from([
                    ("testuser".to_string(), "testpass".to_string()),
                    ("admin".to_string(), "adminpass".to_string()),
                ]),
                realm: "Test Realm".to_string(),
            }),
            skip_paths: vec!["/health".to_string(), "/metrics".to_string(), "/public/.*".to_string()],
        }
    }

    fn create_request(path: &str, headers: HashMap<String, String>) -> RequestContext {
        RequestContext::new(
            "GET".to_string(),
            path.to_string(),
            headers,
            "192.168.1.1".to_string(),
        )
    }

    fn generate_jwt(secret: &str, subject: &str, issuer: &str, expired: bool) -> String {
        #[derive(serde::Serialize)]
        struct TestClaims {
            sub: String,
            exp: usize,
            iat: usize,
            iss: String,
        }

        let now = chrono::Utc::now();
        let expiry = if expired {
            now - chrono::Duration::hours(1)
        } else {
            now + chrono::Duration::hours(1)
        };

        let claims = TestClaims {
            sub: subject.to_string(),
            exp: expiry.timestamp() as usize,
            iat: now.timestamp() as usize,
            iss: issuer.to_string(),
        };

        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn generate_basic_auth(username: &str, password: &str) -> String {
        let credentials = format!("{}:{}", username, password);
        format!("Basic {}", BASE64.encode(credentials.as_bytes()))
    }

    // API Key Tests
    #[tokio::test]
    async fn test_api_key_auth_success() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "test-key-123".to_string());

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Continue(ctx) => {
                assert_eq!(ctx.get_metadata("auth_type"), Some(&"api_key".to_string()));
                assert_eq!(ctx.get_metadata("auth_identity"), Some(&"Test Key".to_string()));
            }
            _ => panic!("Expected Continue action"),
        }
    }

    #[tokio::test]
    async fn test_api_key_invalid() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "invalid-key".to_string());

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action"),
        }
    }

    #[tokio::test]
    async fn test_api_key_route_restriction_allowed() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "restricted-key".to_string());

        let ctx = create_request("/api/restricted/resource", headers);
        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_api_key_route_restriction_denied() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "restricted-key".to_string());

        let ctx = create_request("/api/other", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action for restricted route"),
        }
    }

    #[tokio::test]
    async fn test_api_key_custom_header() {
        let mut config = create_test_config();
        config.api_keys.header_name = "X-Custom-Key".to_string();

        let filter = AuthFilter::new(config).unwrap();

        let mut headers = HashMap::new();
        headers.insert("X-Custom-Key".to_string(), "test-key-123".to_string());

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    // JWT Tests
    #[tokio::test]
    async fn test_jwt_auth_success() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let token = generate_jwt("test-secret-key-for-jwt", "user123", "test-issuer", false);

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {}", token));

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Continue(ctx) => {
                assert_eq!(ctx.get_metadata("auth_type"), Some(&"jwt".to_string()));
                assert_eq!(ctx.get_metadata("user_id"), Some(&"user123".to_string()));
            }
            _ => panic!("Expected Continue action"),
        }
    }

    #[tokio::test]
    async fn test_jwt_auth_expired() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let token = generate_jwt("test-secret-key-for-jwt", "user123", "test-issuer", true);

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {}", token));

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action for expired JWT"),
        }
    }

    #[tokio::test]
    async fn test_jwt_auth_wrong_secret() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let token = generate_jwt("wrong-secret", "user123", "test-issuer", false);

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {}", token));

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action for invalid JWT"),
        }
    }

    #[tokio::test]
    async fn test_jwt_auth_wrong_issuer() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let token = generate_jwt("test-secret-key-for-jwt", "user123", "wrong-issuer", false);

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {}", token));

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action for wrong issuer"),
        }
    }

    #[tokio::test]
    async fn test_jwt_without_bearer_prefix() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let token = generate_jwt("test-secret-key-for-jwt", "user123", "test-issuer", false);

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), token);

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    // Basic Auth Tests
    #[tokio::test]
    async fn test_basic_auth_success() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let auth_header = generate_basic_auth("testuser", "testpass");

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), auth_header);

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Continue(ctx) => {
                assert_eq!(ctx.get_metadata("auth_type"), Some(&"basic".to_string()));
                assert_eq!(ctx.get_metadata("user_id"), Some(&"testuser".to_string()));
            }
            _ => panic!("Expected Continue action"),
        }
    }

    #[tokio::test]
    async fn test_basic_auth_wrong_password() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let auth_header = generate_basic_auth("testuser", "wrongpass");

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), auth_header);

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
                assert!(response.headers.contains_key("WWW-Authenticate"));
            }
            _ => panic!("Expected Respond action"),
        }
    }

    #[tokio::test]
    async fn test_basic_auth_unknown_user() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let auth_header = generate_basic_auth("unknown", "pass");

        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), auth_header);

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action"),
        }
    }

    // Skip Path Tests
    #[tokio::test]
    async fn test_skip_paths() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let ctx = create_request("/health", HashMap::new());
        assert!(!filter.should_process(&ctx));

        let ctx = create_request("/metrics", HashMap::new());
        assert!(!filter.should_process(&ctx));
    }

    #[tokio::test]
    async fn test_skip_paths_regex() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let ctx = create_request("/public/images/logo.png", HashMap::new());
        assert!(!filter.should_process(&ctx));

        let ctx = create_request("/public/styles/main.css", HashMap::new());
        assert!(!filter.should_process(&ctx));
    }

    #[tokio::test]
    async fn test_non_skip_path_requires_auth() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let ctx = create_request("/api/data", HashMap::new());
        assert!(filter.should_process(&ctx));
    }

    // General Tests
    #[tokio::test]
    async fn test_auth_failure_no_credentials() {
        let filter = AuthFilter::new(create_test_config()).unwrap();

        let ctx = create_request("/api/data", HashMap::new());
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action"),
        }
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        assert_eq!(filter.name(), "auth");
    }

    #[tokio::test]
    async fn test_auth_priority_api_key_over_jwt() {
        let filter = AuthFilter::new(create_test_config()).unwrap();
        let token = generate_jwt("test-secret-key-for-jwt", "jwt-user", "test-issuer", false);

        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "test-key-123".to_string());
        headers.insert("Authorization".to_string(), format!("Bearer {}", token));

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Continue(ctx) => {
                // API key should take precedence
                assert_eq!(ctx.get_metadata("auth_type"), Some(&"api_key".to_string()));
            }
            _ => panic!("Expected Continue action"),
        }
    }

    #[tokio::test]
    async fn test_invalid_skip_path_regex() {
        let mut config = create_test_config();
        config.skip_paths = vec!["[invalid".to_string()];

        let result = AuthFilter::new(config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_api_keys_disabled() {
        let mut config = create_test_config();
        config.api_keys.enabled = false;

        let filter = AuthFilter::new(config).unwrap();

        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "test-key-123".to_string());

        let ctx = create_request("/api/data", headers);
        let result = filter.on_request(ctx).await.unwrap();

        // Should fail because API keys are disabled
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 401);
            }
            _ => panic!("Expected Respond action when API keys disabled"),
        }
    }
}
