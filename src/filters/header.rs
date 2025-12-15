use async_trait::async_trait;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::HeaderFilterConfig;
use crate::error::Result;

/// Header manipulation filter
pub struct HeaderFilter {
    config: HeaderFilterConfig,
}

impl HeaderFilter {
    pub fn new(config: HeaderFilterConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Filter for HeaderFilter {
    fn name(&self) -> &'static str {
        "header"
    }

    async fn on_request(&self, mut ctx: RequestContext) -> Result<FilterAction> {
        // Remove headers
        for header in &self.config.request_remove {
            let header_lower = header.to_lowercase();
            ctx.headers
                .retain(|k, _| k.to_lowercase() != header_lower);
        }

        // Add headers
        for (key, value) in &self.config.request_add {
            ctx.headers.insert(key.clone(), value.clone());
        }

        // Add standard proxy headers
        ctx.headers.insert(
            "X-Request-ID".to_string(),
            ctx.id.clone(),
        );

        if !ctx.headers.contains_key("X-Forwarded-For") {
            ctx.headers.insert(
                "X-Forwarded-For".to_string(),
                ctx.client_ip.clone(),
            );
        }

        if !ctx.headers.contains_key("X-Real-IP") {
            ctx.headers.insert(
                "X-Real-IP".to_string(),
                ctx.client_ip.clone(),
            );
        }

        Ok(FilterAction::Continue(ctx))
    }

    async fn on_response(
        &self,
        request: &RequestContext,
        mut response: ResponseContext,
    ) -> Result<ResponseContext> {
        // Remove headers
        for header in &self.config.response_remove {
            let header_lower = header.to_lowercase();
            response.headers
                .retain(|k, _| k.to_lowercase() != header_lower);
        }

        // Add headers
        for (key, value) in &self.config.response_add {
            response.headers.insert(key.clone(), value.clone());
        }

        // Add standard response headers
        response.headers.insert(
            "X-Request-ID".to_string(),
            request.id.clone(),
        );

        // Add processing time header
        let duration_ms = request.start_time.elapsed().as_secs_f64() * 1000.0;
        response.headers.insert(
            "X-Response-Time".to_string(),
            format!("{:.2}ms", duration_ms),
        );

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_header_manipulation() {
        let config = HeaderFilterConfig {
            request_add: HashMap::from([("X-Custom".to_string(), "value".to_string())]),
            request_remove: vec!["X-Remove-Me".to_string()],
            response_add: HashMap::from([("X-Powered-By".to_string(), "Conduit".to_string())]),
            response_remove: vec!["Server".to_string()],
        };

        let filter = HeaderFilter::new(config);

        let mut headers = HashMap::new();
        headers.insert("X-Remove-Me".to_string(), "should be removed".to_string());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert!(!ctx.headers.contains_key("X-Remove-Me"));
            assert_eq!(ctx.headers.get("X-Custom"), Some(&"value".to_string()));
            assert!(ctx.headers.contains_key("X-Request-ID"));
            assert!(ctx.headers.contains_key("X-Forwarded-For"));

            // Test response headers
            let mut response = ResponseContext::new(200);
            response.headers.insert("Server".to_string(), "nginx".to_string());

            let response = filter.on_response(&ctx, response).await.unwrap();
            assert!(!response.headers.contains_key("Server"));
            assert_eq!(
                response.headers.get("X-Powered-By"),
                Some(&"Conduit".to_string())
            );
        } else {
            panic!("Expected Continue action");
        }
    }
}
