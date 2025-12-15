use async_trait::async_trait;
use regex::Regex;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::RequestValidationConfig;
use crate::error::Result;

/// Request validation filter
pub struct ValidationFilter {
    config: RequestValidationConfig,
    blocked_ua_patterns: Vec<Regex>,
}

impl ValidationFilter {
    pub fn new(config: RequestValidationConfig) -> Self {
        let blocked_ua_patterns = config
            .blocked_user_agents
            .iter()
            .filter_map(|pattern| Regex::new(pattern).ok())
            .collect();

        Self {
            config,
            blocked_ua_patterns,
        }
    }

    /// Validate request size limits
    fn validate_size(&self, ctx: &RequestContext) -> Option<&'static str> {
        // Check URI length
        if ctx.uri.len() > self.config.max_uri_length {
            return Some("URI too long");
        }

        // Check header size
        let header_size: usize = ctx
            .headers
            .iter()
            .map(|(k, v)| k.len() + v.len() + 4) // ": " and "\r\n"
            .sum();

        if header_size > self.config.max_header_size {
            return Some("Headers too large");
        }

        // Check body size
        if let Some(ref body) = ctx.body {
            if body.len() > self.config.max_body_size {
                return Some("Request body too large");
            }
        }

        // Check Content-Length header
        if let Some(content_length) = ctx.get_header("Content-Length") {
            if let Ok(len) = content_length.parse::<usize>() {
                if len > self.config.max_body_size {
                    return Some("Content-Length too large");
                }
            }
        }

        None
    }

    /// Check for blocked user agents
    fn is_user_agent_blocked(&self, ctx: &RequestContext) -> bool {
        if let Some(ua) = ctx.get_header("User-Agent") {
            return self.blocked_ua_patterns.iter().any(|re| re.is_match(ua));
        }
        false
    }

    /// Check required headers
    fn check_required_headers(&self, ctx: &RequestContext) -> Option<String> {
        for header in &self.config.required_headers {
            if ctx.get_header(header).is_none() {
                return Some(format!("Missing required header: {}", header));
            }
        }
        None
    }

    /// Validate HTTP method
    fn validate_method(&self, method: &str) -> bool {
        matches!(
            method.to_uppercase().as_str(),
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "TRACE" | "CONNECT"
        )
    }
}

#[async_trait]
impl Filter for ValidationFilter {
    fn name(&self) -> &'static str {
        "validation"
    }

    async fn on_request(&self, ctx: RequestContext) -> Result<FilterAction> {
        // Validate HTTP method
        if !self.validate_method(&ctx.method) {
            tracing::warn!(
                request_id = %ctx.id,
                method = %ctx.method,
                "Invalid HTTP method"
            );
            return Ok(FilterAction::Respond(ResponseContext::error(
                400,
                "Invalid HTTP method",
            )));
        }

        // Validate size limits
        if let Some(error) = self.validate_size(&ctx) {
            tracing::warn!(
                request_id = %ctx.id,
                error = error,
                "Request validation failed"
            );

            let status = if error.contains("too large") || error.contains("too long") {
                413 // Payload Too Large
            } else {
                400
            };

            return Ok(FilterAction::Respond(ResponseContext::error(status, error)));
        }

        // Check blocked user agents
        if self.is_user_agent_blocked(&ctx) {
            tracing::warn!(
                request_id = %ctx.id,
                user_agent = ?ctx.get_header("User-Agent"),
                "Blocked user agent"
            );
            return Ok(FilterAction::Respond(ResponseContext::error(
                403,
                "Forbidden",
            )));
        }

        // Check required headers
        if let Some(error) = self.check_required_headers(&ctx) {
            tracing::warn!(
                request_id = %ctx.id,
                error = %error,
                "Missing required header"
            );
            return Ok(FilterAction::Respond(ResponseContext::error(400, &error)));
        }

        Ok(FilterAction::Continue(ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn create_test_config() -> RequestValidationConfig {
        RequestValidationConfig {
            enabled: true,
            max_body_size: 1024 * 1024, // 1MB
            max_header_size: 8192,
            max_uri_length: 2048,
            blocked_user_agents: vec!["BadBot.*".to_string()],
            required_headers: vec![],
        }
    }

    #[tokio::test]
    async fn test_valid_request() {
        let filter = ValidationFilter::new(create_test_config());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_blocked_user_agent() {
        let filter = ValidationFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), "BadBot/1.0".to_string());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response"),
        }
    }

    #[tokio::test]
    async fn test_uri_too_long() {
        let mut config = create_test_config();
        config.max_uri_length = 10;

        let filter = ValidationFilter::new(config);

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/very/long/path/that/exceeds/limit".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 413);
            }
            _ => panic!("Expected error response"),
        }
    }
}
