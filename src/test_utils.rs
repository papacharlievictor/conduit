//! Test utilities and fixtures for Conduit tests

#![cfg(test)]

use bytes::Bytes;
use std::collections::HashMap;
use std::time::Duration;

use crate::config::*;
use crate::filters::{RequestContext, ResponseContext};

/// Create a test request context with default values
pub fn create_test_request(method: &str, uri: &str) -> RequestContext {
    RequestContext::new(
        method.to_string(),
        uri.to_string(),
        HashMap::new(),
        "192.168.1.100".to_string(),
    )
}

/// Create a test request context with custom headers
pub fn create_test_request_with_headers(
    method: &str,
    uri: &str,
    headers: HashMap<String, String>,
) -> RequestContext {
    RequestContext::new(
        method.to_string(),
        uri.to_string(),
        headers,
        "192.168.1.100".to_string(),
    )
}

/// Create a test request context with custom client IP
pub fn create_test_request_with_ip(method: &str, uri: &str, client_ip: &str) -> RequestContext {
    RequestContext::new(
        method.to_string(),
        uri.to_string(),
        HashMap::new(),
        client_ip.to_string(),
    )
}

/// Create a test request with body
pub fn create_test_request_with_body(method: &str, uri: &str, body: &[u8]) -> RequestContext {
    let mut ctx = create_test_request(method, uri);
    ctx.body = Some(Bytes::copy_from_slice(body));
    ctx
}

/// Create a test response context
pub fn create_test_response(status: u16) -> ResponseContext {
    ResponseContext::new(status)
}

/// Create a test response with body
pub fn create_test_response_with_body(status: u16, body: &[u8]) -> ResponseContext {
    let mut response = ResponseContext::new(status);
    response.body = Some(Bytes::copy_from_slice(body));
    response
}

/// Create a test response with headers
pub fn create_test_response_with_headers(
    status: u16,
    headers: HashMap<String, String>,
) -> ResponseContext {
    let mut response = ResponseContext::new(status);
    response.headers = headers;
    response
}

/// Create default server config for testing
pub fn create_test_server_config() -> ServerConfig {
    ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0, // Random available port
        workers: 1,
        max_connections: 100,
        shutdown_timeout: Duration::from_secs(1),
        tls: None,
        http2: false,
        hot_reload: false,
    }
}

/// Create default proxy config for testing
pub fn create_test_proxy_config() -> ProxyConfig {
    ProxyConfig {
        targets: vec![TargetConfig {
            name: "test-backend".to_string(),
            url: "http://localhost:3000".to_string(),
            weight: 1,
            health_check: None,
            headers: HashMap::new(),
        }],
        timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(2),
        retries: 1,
        load_balancing: LoadBalancingStrategy::RoundRobin,
        circuit_breaker: CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 3,
            reset_timeout: Duration::from_millis(100),
            half_open_requests: 2,
        },
    }
}

/// Create test rate limit config
pub fn create_test_rate_limit_config() -> RateLimitConfig {
    RateLimitConfig {
        enabled: true,
        requests_per_second: 10,
        burst_size: 5,
        key_extractor: RateLimitKeyExtractor::IpAddress,
        per_route: HashMap::new(),
        distributed: false,
    }
}

/// Create test auth config with API key
pub fn create_test_auth_config() -> AuthConfig {
    let mut api_keys = HashMap::new();
    api_keys.insert(
        "test-api-key".to_string(),
        ApiKeyEntry {
            name: "Test Key".to_string(),
            rate_limit: None,
            allowed_routes: vec![],
        },
    );
    api_keys.insert(
        "restricted-key".to_string(),
        ApiKeyEntry {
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
            secret: "test-secret-key-for-jwt-signing".to_string(),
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
        skip_paths: vec![
            "/health".to_string(),
            "/metrics".to_string(),
            "/public/.*".to_string(),
        ],
    }
}

/// Create test CORS config
pub fn create_test_cors_config() -> CorsConfig {
    CorsConfig {
        enabled: true,
        allowed_origins: vec![
            "https://example.com".to_string(),
            "https://app.example.com".to_string(),
        ],
        allowed_methods: vec![
            "GET".to_string(),
            "POST".to_string(),
            "PUT".to_string(),
            "DELETE".to_string(),
            "OPTIONS".to_string(),
        ],
        allowed_headers: vec![
            "Content-Type".to_string(),
            "Authorization".to_string(),
            "X-API-Key".to_string(),
        ],
        expose_headers: vec!["X-Request-ID".to_string()],
        max_age: 86400,
        allow_credentials: false,
    }
}

/// Create test CORS config with wildcard
pub fn create_test_cors_config_wildcard() -> CorsConfig {
    CorsConfig {
        enabled: true,
        allowed_origins: vec!["*".to_string()],
        allowed_methods: vec!["GET".to_string(), "POST".to_string()],
        allowed_headers: vec!["Content-Type".to_string()],
        expose_headers: vec![],
        max_age: 3600,
        allow_credentials: false,
    }
}

/// Create test compression config
pub fn create_test_compression_config() -> CompressionConfig {
    CompressionConfig {
        enabled: true,
        level: 6,
        min_size: 100,
        content_types: vec![
            "application/json".to_string(),
            "text/html".to_string(),
            "text/plain".to_string(),
        ],
    }
}

/// Create test request validation config
pub fn create_test_validation_config() -> RequestValidationConfig {
    RequestValidationConfig {
        enabled: true,
        max_body_size: 1024 * 1024, // 1MB
        max_header_size: 8192,
        max_uri_length: 2048,
        blocked_user_agents: vec![
            "BadBot.*".to_string(),
            "Malicious.*".to_string(),
        ],
        required_headers: vec![],
    }
}

/// Create test IP filter config (blacklist mode)
pub fn create_test_ip_filter_blacklist() -> IpFilterConfig {
    IpFilterConfig {
        enabled: true,
        whitelist: vec![],
        blacklist: vec![
            "10.0.0.0/8".to_string(),
            "192.168.100.1".to_string(),
        ],
        mode: IpFilterMode::Blacklist,
    }
}

/// Create test IP filter config (whitelist mode)
pub fn create_test_ip_filter_whitelist() -> IpFilterConfig {
    IpFilterConfig {
        enabled: true,
        whitelist: vec![
            "192.168.1.0/24".to_string(),
            "10.0.0.1".to_string(),
        ],
        blacklist: vec![],
        mode: IpFilterMode::Whitelist,
    }
}

/// Create test header filter config
pub fn create_test_header_filter_config() -> HeaderFilterConfig {
    HeaderFilterConfig {
        request_add: HashMap::from([
            ("X-Proxy".to_string(), "Conduit".to_string()),
            ("X-Request-Start".to_string(), "test".to_string()),
        ]),
        request_remove: vec!["X-Remove-Me".to_string()],
        response_add: HashMap::from([
            ("X-Powered-By".to_string(), "Conduit".to_string()),
        ]),
        response_remove: vec!["Server".to_string()],
    }
}

/// Create test URL rewrite config
pub fn create_test_url_rewrite_config() -> UrlRewriteConfig {
    UrlRewriteConfig {
        enabled: true,
        rules: vec![
            RewriteRule {
                pattern: r"^/api/v1/(.*)$".to_string(),
                replacement: "/api/v2/$1".to_string(),
                redirect: false,
                redirect_code: 301,
            },
            RewriteRule {
                pattern: r"^/old-path/(.*)$".to_string(),
                replacement: "/new-path/$1".to_string(),
                redirect: true,
                redirect_code: 301,
            },
            RewriteRule {
                pattern: r"^/temp-redirect/(.*)$".to_string(),
                replacement: "/destination/$1".to_string(),
                redirect: true,
                redirect_code: 302,
            },
        ],
    }
}

/// Create a complete test settings
pub fn create_test_settings() -> Settings {
    Settings {
        server: create_test_server_config(),
        proxy: create_test_proxy_config(),
        filters: FiltersConfig {
            rate_limit: Some(create_test_rate_limit_config()),
            auth: Some(create_test_auth_config()),
            cors: Some(create_test_cors_config()),
            compression: Some(create_test_compression_config()),
            request_validation: Some(create_test_validation_config()),
            ip_filter: None,
            header_filter: Some(create_test_header_filter_config()),
            url_rewrite: None,
        },
        logging: LoggingConfig::default(),
        metrics: MetricsConfig::default(),
        health: HealthConfig::default(),
        tracing: TracingConfig::default(),
        redis: None,
    }
}

/// Generate a valid JWT token for testing
pub fn generate_test_jwt(secret: &str, subject: &str, expiry_hours: i64) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize)]
    struct TestClaims {
        sub: String,
        exp: usize,
        iat: usize,
        iss: String,
    }

    let now = chrono::Utc::now();
    let expiry = now + chrono::Duration::hours(expiry_hours);

    let claims = TestClaims {
        sub: subject.to_string(),
        exp: expiry.timestamp() as usize,
        iat: now.timestamp() as usize,
        iss: "test-issuer".to_string(),
    };

    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .expect("Failed to generate test JWT")
}

/// Generate an expired JWT token for testing
pub fn generate_expired_jwt(secret: &str, subject: &str) -> String {
    generate_test_jwt(secret, subject, -1) // Expired 1 hour ago
}

/// Generate basic auth header value
pub fn generate_basic_auth(username: &str, password: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    let credentials = format!("{}:{}", username, password);
    format!("Basic {}", BASE64.encode(credentials.as_bytes()))
}

/// Helper macro for asserting filter continues
#[macro_export]
macro_rules! assert_filter_continues {
    ($result:expr) => {
        match $result {
            Ok(crate::filters::FilterAction::Continue(_)) => {}
            Ok(crate::filters::FilterAction::ModifyRequest(_)) => {}
            other => panic!("Expected Continue or ModifyRequest, got {:?}", other),
        }
    };
}

/// Helper macro for asserting filter responds
#[macro_export]
macro_rules! assert_filter_responds {
    ($result:expr, $status:expr) => {
        match $result {
            Ok(crate::filters::FilterAction::Respond(response)) => {
                assert_eq!(response.status_code, $status);
            }
            other => panic!("Expected Respond with status {}, got {:?}", $status, other),
        }
    };
}
