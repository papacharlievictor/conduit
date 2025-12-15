//! # Conduit
//!
//! A fast, resilient API middleware platform written in Rust.
//!
//! Conduit is a high-performance reverse proxy and API gateway designed to handle
//! common API processing tasks such as authentication, rate limiting, request
//! validation, and more.
//!
//! Conduit provides enterprise-grade API gateway functionality including:
//!
//! - **Rate Limiting**: Token bucket rate limiting with configurable limits per IP, API key, or custom keys
//! - **Distributed Rate Limiting**: Redis-backed rate limiting for multi-instance deployments
//! - **Authentication**: API key, JWT, and Basic authentication support
//! - **Load Balancing**: Round-robin, weighted, least connections, random, and IP hash strategies
//! - **Circuit Breaker**: Automatic failure detection and recovery for upstream services
//! - **CORS**: Full Cross-Origin Resource Sharing support
//! - **Compression**: Gzip and deflate response compression
//! - **URL Rewriting**: Regex-based URL rewriting and redirects
//! - **Request Validation**: Size limits, blocked user agents, required headers
//! - **IP Filtering**: Whitelist and blacklist support with CIDR notation
//! - **Header Manipulation**: Add, remove, or modify request/response headers
//! - **Metrics**: Prometheus-compatible metrics endpoint
//! - **Health Checks**: Active health checking for upstream backends
//! - **TLS/HTTPS**: Full TLS support with rustls
//! - **HTTP/2**: HTTP/2 support with automatic protocol negotiation
//! - **Hot Reload**: Configuration hot reload without restart
//! - **OpenTelemetry**: Distributed tracing with OTLP export
//! - **Body Logging**: Request/response body capture with sensitive field masking
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use conduit::{config, server::Server};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     // Load configuration
//!     let config = config::load_config("config.yaml")?;
//!
//!     // Create and run server
//!     let server = Server::new(config)?;
//!     let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
//!
//!     server.run(shutdown_rx).await?;
//!     Ok(())
//! }
//! ```
//!
//! ## Configuration
//!
//! Conduit uses YAML, TOML, or JSON configuration files:
//!
//! ```yaml
//! server:
//!   host: "0.0.0.0"
//!   port: 8080
//!
//! proxy:
//!   targets:
//!     - name: "api-backend"
//!       url: "http://localhost:3000"
//!       weight: 1
//!   load_balancing: round_robin
//!   timeout: "30s"
//!
//! filters:
//!   rate_limit:
//!     enabled: true
//!     requests_per_second: 100
//!     burst_size: 50
//!
//!   auth:
//!     enabled: true
//!     api_keys:
//!       enabled: true
//!       keys:
//!         "your-api-key":
//!           name: "Example Key"
//! ```

pub mod config;
pub mod distributed;
pub mod error;
pub mod filters;
pub mod health;
pub mod hot_reload;
pub mod metrics;
pub mod proxy;
pub mod server;
pub mod tls;
pub mod tracing_otel;

#[cfg(test)]
pub mod test_utils;

pub use config::{load_config, load_config_with_env, Settings};
pub use error::{ConduitError, Result};
pub use server::Server;

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
