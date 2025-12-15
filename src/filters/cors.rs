use async_trait::async_trait;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::CorsConfig;
use crate::error::Result;

/// CORS (Cross-Origin Resource Sharing) filter
pub struct CorsFilter {
    config: CorsConfig,
}

impl CorsFilter {
    pub fn new(config: CorsConfig) -> Self {
        Self { config }
    }

    /// Check if origin is allowed
    fn is_origin_allowed(&self, origin: &str) -> bool {
        self.config.allowed_origins.iter().any(|allowed| {
            allowed == "*" || allowed == origin || {
                // Support wildcard subdomains like "*.example.com"
                if allowed.starts_with("*.") {
                    let suffix = &allowed[1..];
                    origin.ends_with(suffix)
                } else {
                    false
                }
            }
        })
    }

    /// Check if method is allowed
    fn is_method_allowed(&self, method: &str) -> bool {
        self.config
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
    }

    /// Build CORS response headers
    fn build_cors_headers(&self, origin: &str) -> Vec<(String, String)> {
        let mut headers = Vec::new();

        // Access-Control-Allow-Origin
        if self.config.allowed_origins.contains(&"*".to_string()) {
            headers.push(("Access-Control-Allow-Origin".to_string(), "*".to_string()));
        } else {
            headers.push((
                "Access-Control-Allow-Origin".to_string(),
                origin.to_string(),
            ));
        }

        // Access-Control-Allow-Methods
        headers.push((
            "Access-Control-Allow-Methods".to_string(),
            self.config.allowed_methods.join(", "),
        ));

        // Access-Control-Allow-Headers
        if !self.config.allowed_headers.is_empty() {
            headers.push((
                "Access-Control-Allow-Headers".to_string(),
                self.config.allowed_headers.join(", "),
            ));
        }

        // Access-Control-Expose-Headers
        if !self.config.expose_headers.is_empty() {
            headers.push((
                "Access-Control-Expose-Headers".to_string(),
                self.config.expose_headers.join(", "),
            ));
        }

        // Access-Control-Max-Age
        if self.config.max_age > 0 {
            headers.push((
                "Access-Control-Max-Age".to_string(),
                self.config.max_age.to_string(),
            ));
        }

        // Access-Control-Allow-Credentials
        if self.config.allow_credentials {
            headers.push((
                "Access-Control-Allow-Credentials".to_string(),
                "true".to_string(),
            ));
        }

        headers
    }

    /// Handle preflight OPTIONS request
    fn handle_preflight(&self, origin: &str, request_method: Option<&str>) -> ResponseContext {
        // Validate the requested method
        if let Some(method) = request_method {
            if !self.is_method_allowed(method) {
                return ResponseContext::error(403, "Method not allowed by CORS policy");
            }
        }

        let mut response = ResponseContext::new(204);

        for (key, value) in self.build_cors_headers(origin) {
            response.headers.insert(key, value);
        }

        response
    }
}

#[async_trait]
impl Filter for CorsFilter {
    fn name(&self) -> &'static str {
        "cors"
    }

    async fn on_request(&self, ctx: RequestContext) -> Result<FilterAction> {
        let origin = match ctx.get_header("Origin") {
            Some(o) => o.clone(),
            None => return Ok(FilterAction::Continue(ctx)), // No CORS needed for same-origin requests
        };

        // Check if origin is allowed
        if !self.is_origin_allowed(&origin) {
            tracing::warn!(
                origin = %origin,
                request_id = %ctx.id,
                "CORS: Origin not allowed"
            );
            return Ok(FilterAction::Respond(ResponseContext::error(
                403,
                "Origin not allowed by CORS policy",
            )));
        }

        // Handle preflight request
        if ctx.method == "OPTIONS" {
            let request_method = ctx.get_header("Access-Control-Request-Method").cloned();

            tracing::debug!(
                origin = %origin,
                request_method = ?request_method,
                "Handling CORS preflight request"
            );

            return Ok(FilterAction::Respond(
                self.handle_preflight(&origin, request_method.as_deref()),
            ));
        }

        Ok(FilterAction::Continue(ctx))
    }

    async fn on_response(
        &self,
        request: &RequestContext,
        mut response: ResponseContext,
    ) -> Result<ResponseContext> {
        // Add CORS headers to all responses if Origin header was present
        if let Some(origin) = request.get_header("Origin") {
            if self.is_origin_allowed(origin) {
                for (key, value) in self.build_cors_headers(origin) {
                    response.headers.insert(key, value);
                }
            }
        }

        // Add Vary header to indicate response varies by Origin
        response
            .headers
            .entry("Vary".to_string())
            .or_insert_with(|| "Origin".to_string());

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn create_test_config() -> CorsConfig {
        CorsConfig {
            enabled: true,
            allowed_origins: vec!["https://example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "POST".to_string()],
            allowed_headers: vec!["Content-Type".to_string(), "Authorization".to_string()],
            expose_headers: vec!["X-Custom-Header".to_string()],
            max_age: 86400,
            allow_credentials: false,
        }
    }

    fn create_request(method: &str, origin: Option<&str>) -> RequestContext {
        let mut headers = HashMap::new();
        if let Some(o) = origin {
            headers.insert("Origin".to_string(), o.to_string());
        }

        RequestContext::new(
            method.to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        )
    }

    #[tokio::test]
    async fn test_cors_allows_valid_origin() {
        let filter = CorsFilter::new(create_test_config());
        let ctx = create_request("GET", Some("https://example.com"));

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_cors_blocks_invalid_origin() {
        let filter = CorsFilter::new(create_test_config());
        let ctx = create_request("GET", Some("https://evil.com"));

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response"),
        }
    }

    #[tokio::test]
    async fn test_cors_no_origin_header_passes() {
        let filter = CorsFilter::new(create_test_config());
        let ctx = create_request("GET", None);

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_cors_preflight() {
        let filter = CorsFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("Origin".to_string(), "https://example.com".to_string());
        headers.insert("Access-Control-Request-Method".to_string(), "POST".to_string());

        let ctx = RequestContext::new(
            "OPTIONS".to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 204);
                assert!(response.headers.contains_key("Access-Control-Allow-Origin"));
                assert!(response.headers.contains_key("Access-Control-Allow-Methods"));
                assert!(response.headers.contains_key("Access-Control-Allow-Headers"));
                assert!(response.headers.contains_key("Access-Control-Max-Age"));
            }
            _ => panic!("Expected preflight response"),
        }
    }

    #[tokio::test]
    async fn test_cors_preflight_disallowed_method() {
        let filter = CorsFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("Origin".to_string(), "https://example.com".to_string());
        headers.insert("Access-Control-Request-Method".to_string(), "DELETE".to_string());

        let ctx = RequestContext::new(
            "OPTIONS".to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected forbidden response"),
        }
    }

    #[tokio::test]
    async fn test_cors_wildcard_origin() {
        let config = CorsConfig {
            enabled: true,
            allowed_origins: vec!["*".to_string()],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            expose_headers: vec![],
            max_age: 0,
            allow_credentials: false,
        };

        let filter = CorsFilter::new(config);
        let ctx = create_request("GET", Some("https://any-origin.com"));

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_cors_subdomain_wildcard() {
        let config = CorsConfig {
            enabled: true,
            allowed_origins: vec!["*.example.com".to_string()],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            expose_headers: vec![],
            max_age: 0,
            allow_credentials: false,
        };

        let filter = CorsFilter::new(config);

        // Should allow subdomain
        let ctx1 = create_request("GET", Some("https://api.example.com"));
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Should allow deep subdomain
        let ctx2 = create_request("GET", Some("https://app.api.example.com"));
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        // Should block other domains
        let ctx3 = create_request("GET", Some("https://example.org"));
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_cors_multiple_origins() {
        let config = CorsConfig {
            enabled: true,
            allowed_origins: vec![
                "https://app1.com".to_string(),
                "https://app2.com".to_string(),
            ],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            expose_headers: vec![],
            max_age: 0,
            allow_credentials: false,
        };

        let filter = CorsFilter::new(config);

        let ctx1 = create_request("GET", Some("https://app1.com"));
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        let ctx2 = create_request("GET", Some("https://app2.com"));
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        let ctx3 = create_request("GET", Some("https://app3.com"));
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_cors_response_headers() {
        let filter = CorsFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("Origin".to_string(), "https://example.com".to_string());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            let response = ResponseContext::new(200);
            let response = filter.on_response(&ctx, response).await.unwrap();

            assert!(response.headers.contains_key("Access-Control-Allow-Origin"));
            assert!(response.headers.contains_key("Access-Control-Expose-Headers"));
            assert!(response.headers.contains_key("Vary"));
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_cors_credentials() {
        let mut config = create_test_config();
        config.allow_credentials = true;

        let filter = CorsFilter::new(config);

        let mut headers = HashMap::new();
        headers.insert("Origin".to_string(), "https://example.com".to_string());
        headers.insert("Access-Control-Request-Method".to_string(), "POST".to_string());

        let ctx = RequestContext::new(
            "OPTIONS".to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(
                    response.headers.get("Access-Control-Allow-Credentials"),
                    Some(&"true".to_string())
                );
            }
            _ => panic!("Expected preflight response"),
        }
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = CorsFilter::new(create_test_config());
        assert_eq!(filter.name(), "cors");
    }
}
