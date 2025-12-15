use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Main configuration structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub server: ServerConfig,
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub filters: FiltersConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub health: HealthConfig,
    #[serde(default)]
    pub tracing: TracingConfig,
    #[serde(default)]
    pub redis: Option<RedisConfig>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            proxy: ProxyConfig::default(),
            filters: FiltersConfig::default(),
            logging: LoggingConfig::default(),
            metrics: MetricsConfig::default(),
            health: HealthConfig::default(),
            tracing: TracingConfig::default(),
            redis: None,
        }
    }
}

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_workers")]
    pub workers: usize,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(with = "humantime_serde", default = "default_shutdown_timeout")]
    pub shutdown_timeout: Duration,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default = "default_true")]
    pub http2: bool,
    #[serde(default)]
    pub hot_reload: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8080,
            workers: num_cpus::get(),
            max_connections: 10000,
            shutdown_timeout: Duration::from_secs(30),
            tls: None,
            http2: true,
            hot_reload: false,
        }
    }
}

/// TLS configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: String,
    pub key_path: String,
    #[serde(default)]
    pub client_auth: Option<ClientAuthConfig>,
}

/// Client certificate authentication config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientAuthConfig {
    pub ca_path: String,
    #[serde(default)]
    pub required: bool,
}

/// Proxy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub targets: Vec<TargetConfig>,
    #[serde(with = "humantime_serde", default = "default_timeout")]
    pub timeout: Duration,
    #[serde(with = "humantime_serde", default = "default_connect_timeout")]
    pub connect_timeout: Duration,
    #[serde(default = "default_retries")]
    pub retries: u32,
    #[serde(default)]
    pub load_balancing: LoadBalancingStrategy,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            targets: vec![],
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            retries: 3,
            load_balancing: LoadBalancingStrategy::RoundRobin,
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }
}

/// Target/upstream server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// Health check configuration for upstream
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    pub path: String,
    #[serde(with = "humantime_serde", default = "default_health_interval")]
    pub interval: Duration,
    #[serde(with = "humantime_serde", default = "default_health_timeout")]
    pub timeout: Duration,
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
}

/// Load balancing strategies
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancingStrategy {
    #[default]
    RoundRobin,
    Random,
    LeastConnections,
    WeightedRoundRobin,
    IpHash,
}

/// Circuit breaker configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(with = "humantime_serde", default = "default_reset_timeout")]
    pub reset_timeout: Duration,
    #[serde(default = "default_half_open_requests")]
    pub half_open_requests: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 5,
            reset_timeout: Duration::from_secs(30),
            half_open_requests: 3,
        }
    }
}

/// Filters configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FiltersConfig {
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    #[serde(default)]
    pub compression: Option<CompressionConfig>,
    #[serde(default)]
    pub request_validation: Option<RequestValidationConfig>,
    #[serde(default)]
    pub ip_filter: Option<IpFilterConfig>,
    #[serde(default)]
    pub header_filter: Option<HeaderFilterConfig>,
    #[serde(default)]
    pub url_rewrite: Option<UrlRewriteConfig>,
}

/// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_requests_per_second")]
    pub requests_per_second: u32,
    #[serde(default = "default_burst_size")]
    pub burst_size: u32,
    #[serde(default)]
    pub key_extractor: RateLimitKeyExtractor,
    #[serde(default)]
    pub per_route: HashMap<String, RouteRateLimit>,
    /// Enable distributed rate limiting via Redis
    #[serde(default)]
    pub distributed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRateLimit {
    pub requests_per_second: u32,
    pub burst_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKeyExtractor {
    #[default]
    IpAddress,
    ApiKey,
    UserId,
    Custom(String),
}

/// Authentication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub api_keys: ApiKeyConfig,
    #[serde(default)]
    pub jwt: Option<JwtConfig>,
    #[serde(default)]
    pub basic: Option<BasicAuthConfig>,
    #[serde(default)]
    pub skip_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ApiKeyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_api_key_header")]
    pub header_name: String,
    #[serde(default)]
    pub keys: HashMap<String, ApiKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyEntry {
    pub name: String,
    #[serde(default)]
    pub rate_limit: Option<u32>,
    #[serde(default)]
    pub allowed_routes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtConfig {
    pub secret: String,
    #[serde(default = "default_jwt_algorithm")]
    pub algorithm: String,
    #[serde(default = "default_jwt_header")]
    pub header_name: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicAuthConfig {
    pub users: HashMap<String, String>,
    #[serde(default)]
    pub realm: String,
}

/// CORS configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_cors_origins")]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allowed_methods: Vec<String>,
    #[serde(default = "default_cors_headers")]
    pub allowed_headers: Vec<String>,
    #[serde(default)]
    pub expose_headers: Vec<String>,
    #[serde(default = "default_cors_max_age")]
    pub max_age: u64,
    #[serde(default)]
    pub allow_credentials: bool,
}

/// Compression configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_compression_level")]
    pub level: u32,
    #[serde(default = "default_min_size")]
    pub min_size: usize,
    #[serde(default = "default_content_types")]
    pub content_types: Vec<String>,
}

/// Request validation configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestValidationConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_body_size")]
    pub max_body_size: usize,
    #[serde(default = "default_max_header_size")]
    pub max_header_size: usize,
    #[serde(default = "default_max_uri_length")]
    pub max_uri_length: usize,
    #[serde(default)]
    pub blocked_user_agents: Vec<String>,
    #[serde(default)]
    pub required_headers: Vec<String>,
}

/// IP filtering configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpFilterConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub whitelist: Vec<String>,
    #[serde(default)]
    pub blacklist: Vec<String>,
    #[serde(default)]
    pub mode: IpFilterMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpFilterMode {
    #[default]
    Blacklist,
    Whitelist,
}

/// Header filter configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderFilterConfig {
    #[serde(default)]
    pub request_add: HashMap<String, String>,
    #[serde(default)]
    pub request_remove: Vec<String>,
    #[serde(default)]
    pub response_add: HashMap<String, String>,
    #[serde(default)]
    pub response_remove: Vec<String>,
}

/// URL rewrite configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlRewriteConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<RewriteRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRule {
    pub pattern: String,
    pub replacement: String,
    #[serde(default)]
    pub redirect: bool,
    #[serde(default = "default_redirect_code")]
    pub redirect_code: u16,
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_format")]
    pub format: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub access_log: Option<AccessLogConfig>,
    /// Body logging configuration
    #[serde(default)]
    pub body_logging: BodyLoggingConfig,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "pretty".to_string(),
            file: None,
            access_log: None,
            body_logging: BodyLoggingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessLogConfig {
    pub enabled: bool,
    pub path: String,
    #[serde(default = "default_access_log_format")]
    pub format: String,
}

/// Request/Response body logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyLoggingConfig {
    /// Log request bodies
    #[serde(default)]
    pub request: bool,
    /// Log response bodies
    #[serde(default)]
    pub response: bool,
    /// Maximum body size to log (bytes), larger bodies are truncated
    #[serde(default = "default_body_log_max_size")]
    pub max_size: usize,
    /// Content types to log (empty means all text-based types)
    #[serde(default = "default_body_log_content_types")]
    pub content_types: Vec<String>,
    /// Mask sensitive fields in JSON bodies
    #[serde(default = "default_true")]
    pub mask_sensitive: bool,
    /// Sensitive field names to mask
    #[serde(default = "default_sensitive_fields")]
    pub sensitive_fields: Vec<String>,
}

impl Default for BodyLoggingConfig {
    fn default() -> Self {
        Self {
            request: false,
            response: false,
            max_size: 8192,
            content_types: default_body_log_content_types(),
            mask_sensitive: true,
            sensitive_fields: default_sensitive_fields(),
        }
    }
}

/// Metrics configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_metrics_path")]
    pub path: String,
    #[serde(default = "default_metrics_port")]
    pub port: u16,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/metrics".to_string(),
            port: 9090,
        }
    }
}

/// Health check endpoint configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_health_path")]
    pub path: String,
    #[serde(default = "default_ready_path")]
    pub ready_path: String,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/health".to_string(),
            ready_path: "/ready".to_string(),
        }
    }
}

/// OpenTelemetry tracing configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracingConfig {
    /// Enable OpenTelemetry tracing
    #[serde(default)]
    pub enabled: bool,
    /// OTLP endpoint URL
    #[serde(default = "default_otlp_endpoint")]
    pub otlp_endpoint: String,
    /// Service name for tracing
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Sample rate (0.0 to 1.0)
    #[serde(default = "default_sample_rate")]
    pub sample_rate: f64,
    /// Propagate trace context headers
    #[serde(default = "default_true")]
    pub propagate_context: bool,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: "http://localhost:4317".to_string(),
            service_name: "conduit".to_string(),
            sample_rate: 1.0,
            propagate_context: true,
        }
    }
}

/// Redis configuration for distributed features
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisConfig {
    /// Redis connection URL
    pub url: String,
    /// Connection pool size
    #[serde(default = "default_redis_pool_size")]
    pub pool_size: u32,
    /// Connection timeout
    #[serde(with = "humantime_serde", default = "default_redis_timeout")]
    pub connection_timeout: Duration,
    /// Key prefix for rate limiting
    #[serde(default = "default_redis_key_prefix")]
    pub key_prefix: String,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            url: "redis://localhost:6379".to_string(),
            pool_size: 10,
            connection_timeout: Duration::from_secs(5),
            key_prefix: "conduit:".to_string(),
        }
    }
}

// Default value functions
fn default_workers() -> usize {
    num_cpus::get()
}

fn default_max_connections() -> usize {
    10000
}

fn default_shutdown_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_connect_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_retries() -> u32 {
    3
}

fn default_weight() -> u32 {
    1
}

fn default_health_interval() -> Duration {
    Duration::from_secs(10)
}

fn default_health_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_healthy_threshold() -> u32 {
    2
}

fn default_unhealthy_threshold() -> u32 {
    3
}

fn default_failure_threshold() -> u32 {
    5
}

fn default_reset_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_half_open_requests() -> u32 {
    3
}

fn default_requests_per_second() -> u32 {
    100
}

fn default_burst_size() -> u32 {
    50
}

fn default_api_key_header() -> String {
    "X-API-Key".to_string()
}

fn default_jwt_algorithm() -> String {
    "HS256".to_string()
}

fn default_jwt_header() -> String {
    "Authorization".to_string()
}

fn default_cors_origins() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".to_string(),
        "POST".to_string(),
        "PUT".to_string(),
        "DELETE".to_string(),
        "OPTIONS".to_string(),
    ]
}

fn default_cors_headers() -> Vec<String> {
    vec![
        "Content-Type".to_string(),
        "Authorization".to_string(),
        "X-API-Key".to_string(),
    ]
}

fn default_cors_max_age() -> u64 {
    86400
}

fn default_compression_level() -> u32 {
    6
}

fn default_min_size() -> usize {
    1024
}

fn default_content_types() -> Vec<String> {
    vec![
        "text/html".to_string(),
        "text/plain".to_string(),
        "text/css".to_string(),
        "text/javascript".to_string(),
        "application/json".to_string(),
        "application/javascript".to_string(),
        "application/xml".to_string(),
    ]
}

fn default_max_body_size() -> usize {
    10 * 1024 * 1024 // 10MB
}

fn default_max_header_size() -> usize {
    8 * 1024 // 8KB
}

fn default_max_uri_length() -> usize {
    2048
}

fn default_redirect_code() -> u16 {
    301
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_format() -> String {
    "pretty".to_string()
}

fn default_access_log_format() -> String {
    "combined".to_string()
}

fn default_metrics_path() -> String {
    "/metrics".to_string()
}

fn default_metrics_port() -> u16 {
    9090
}

fn default_health_path() -> String {
    "/health".to_string()
}

fn default_ready_path() -> String {
    "/ready".to_string()
}

fn default_true() -> bool {
    true
}

fn default_body_log_max_size() -> usize {
    8192
}

fn default_body_log_content_types() -> Vec<String> {
    vec![
        "application/json".to_string(),
        "application/xml".to_string(),
        "text/plain".to_string(),
        "text/html".to_string(),
    ]
}

fn default_sensitive_fields() -> Vec<String> {
    vec![
        "password".to_string(),
        "secret".to_string(),
        "token".to_string(),
        "api_key".to_string(),
        "apikey".to_string(),
        "authorization".to_string(),
        "credit_card".to_string(),
        "ssn".to_string(),
    ]
}

fn default_otlp_endpoint() -> String {
    "http://localhost:4317".to_string()
}

fn default_service_name() -> String {
    "conduit".to_string()
}

fn default_sample_rate() -> f64 {
    1.0
}

fn default_redis_pool_size() -> u32 {
    10
}

fn default_redis_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_redis_key_prefix() -> String {
    "conduit:".to_string()
}

/// Helper module for deserializing durations
mod humantime_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    pub fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("{}s", duration.as_secs()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_duration(&s).map_err(serde::de::Error::custom)
    }

    fn parse_duration(s: &str) -> Result<Duration, String> {
        let s = s.trim();
        if s.ends_with("ms") {
            let n: u64 = s.trim_end_matches("ms").parse().map_err(|e| format!("{}", e))?;
            Ok(Duration::from_millis(n))
        } else if s.ends_with('s') {
            let n: u64 = s.trim_end_matches('s').parse().map_err(|e| format!("{}", e))?;
            Ok(Duration::from_secs(n))
        } else if s.ends_with('m') {
            let n: u64 = s.trim_end_matches('m').parse().map_err(|e| format!("{}", e))?;
            Ok(Duration::from_secs(n * 60))
        } else if s.ends_with('h') {
            let n: u64 = s.trim_end_matches('h').parse().map_err(|e| format!("{}", e))?;
            Ok(Duration::from_secs(n * 3600))
        } else {
            // Assume seconds if no suffix
            let n: u64 = s.parse().map_err(|e| format!("{}", e))?;
            Ok(Duration::from_secs(n))
        }
    }
}
