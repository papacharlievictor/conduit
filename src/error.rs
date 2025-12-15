use thiserror::Error;

/// Core error types for Conduit
#[derive(Error, Debug)]
pub enum ConduitError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Proxy error: {0}")]
    Proxy(String),

    #[error("Filter error: {0}")]
    Filter(String),

    #[error("Authentication error: {0}")]
    Auth(String),

    #[error("Rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Upstream error: {0}")]
    Upstream(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] hyper::Error),

    #[error("Request error: {0}")]
    Request(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

impl ConduitError {
    /// Returns the HTTP status code for this error
    pub fn status_code(&self) -> u16 {
        match self {
            ConduitError::Auth(_) => 401,
            ConduitError::RateLimited(_) => 429,
            ConduitError::Validation(_) => 400,
            ConduitError::Upstream(_) => 502,
            ConduitError::Config(_) => 500,
            ConduitError::Filter(_) => 500,
            ConduitError::Proxy(_) => 502,
            ConduitError::Internal(_) => 500,
            ConduitError::Io(_) => 500,
            ConduitError::Http(_) => 502,
            ConduitError::Request(_) => 502,
            ConduitError::Json(_) => 400,
            ConduitError::Yaml(_) => 500,
        }
    }

    /// Returns a machine-readable error code
    pub fn error_code(&self) -> &'static str {
        match self {
            ConduitError::Auth(_) => "AUTH_ERROR",
            ConduitError::RateLimited(_) => "RATE_LIMITED",
            ConduitError::Validation(_) => "VALIDATION_ERROR",
            ConduitError::Upstream(_) => "UPSTREAM_ERROR",
            ConduitError::Config(_) => "CONFIG_ERROR",
            ConduitError::Filter(_) => "FILTER_ERROR",
            ConduitError::Proxy(_) => "PROXY_ERROR",
            ConduitError::Internal(_) => "INTERNAL_ERROR",
            ConduitError::Io(_) => "IO_ERROR",
            ConduitError::Http(_) => "HTTP_ERROR",
            ConduitError::Request(_) => "REQUEST_ERROR",
            ConduitError::Json(_) => "JSON_ERROR",
            ConduitError::Yaml(_) => "YAML_ERROR",
        }
    }
}

pub type Result<T> = std::result::Result<T, ConduitError>;
