mod filter;
mod rate_limit;
mod auth;
mod cors;
mod compression;
mod logging;
mod validation;
mod ip_filter;
mod header;
mod url_rewrite;

pub use filter::*;
pub use rate_limit::*;
pub use auth::*;
pub use cors::*;
pub use compression::*;
pub use logging::*;
pub use validation::*;
pub use ip_filter::*;
pub use header::*;
pub use url_rewrite::*;

use crate::config::FiltersConfig;
use crate::error::Result;
use std::sync::Arc;

/// Build the filter chain from configuration
pub fn build_filter_chain(config: &FiltersConfig) -> Result<FilterChain> {
    let mut filters: Vec<Arc<dyn Filter>> = Vec::new();

    // Order matters - filters are executed in order

    // 1. IP filtering (early rejection)
    if let Some(ref ip_config) = config.ip_filter {
        if ip_config.enabled {
            filters.push(Arc::new(IpFilter::new(ip_config.clone())));
        }
    }

    // 2. Request validation (reject invalid requests early)
    if let Some(ref validation_config) = config.request_validation {
        if validation_config.enabled {
            filters.push(Arc::new(ValidationFilter::new(validation_config.clone())));
        }
    }

    // 3. CORS (handle preflight before auth)
    if let Some(ref cors_config) = config.cors {
        if cors_config.enabled {
            filters.push(Arc::new(CorsFilter::new(cors_config.clone())));
        }
    }

    // 4. Rate limiting (before expensive operations)
    if let Some(ref rate_config) = config.rate_limit {
        if rate_config.enabled {
            filters.push(Arc::new(RateLimitFilter::new(rate_config.clone())?));
        }
    }

    // 5. Authentication
    if let Some(ref auth_config) = config.auth {
        if auth_config.enabled {
            filters.push(Arc::new(AuthFilter::new(auth_config.clone())?));
        }
    }

    // 6. URL rewriting (before proxying)
    if let Some(ref rewrite_config) = config.url_rewrite {
        if rewrite_config.enabled {
            filters.push(Arc::new(UrlRewriteFilter::new(rewrite_config.clone())?));
        }
    }

    // 7. Header manipulation
    if let Some(ref header_config) = config.header_filter {
        filters.push(Arc::new(HeaderFilter::new(header_config.clone())));
    }

    // 8. Compression (for responses)
    if let Some(ref compression_config) = config.compression {
        if compression_config.enabled {
            filters.push(Arc::new(CompressionFilter::new(compression_config.clone())));
        }
    }

    // Always add logging filter at the end for request timing
    filters.push(Arc::new(LoggingFilter::new()));

    Ok(FilterChain::new(filters))
}
