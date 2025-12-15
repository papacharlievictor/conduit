//! Request/response logging filter with body capture support

use async_trait::async_trait;
use serde_json::Value;
use std::time::Instant;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::BodyLoggingConfig;
use crate::error::Result;

/// Logging filter for request/response logging with optional body capture
pub struct LoggingFilter {
    start_times: dashmap::DashMap<String, Instant>,
    body_config: BodyLoggingConfig,
}

impl LoggingFilter {
    pub fn new() -> Self {
        Self {
            start_times: dashmap::DashMap::new(),
            body_config: BodyLoggingConfig::default(),
        }
    }

    /// Create with body logging configuration
    pub fn with_body_config(body_config: BodyLoggingConfig) -> Self {
        Self {
            start_times: dashmap::DashMap::new(),
            body_config,
        }
    }

    /// Check if content type should have body logged
    fn should_log_content_type(&self, content_type: &str) -> bool {
        if self.body_config.content_types.is_empty() {
            // Default: log text-based types
            content_type.starts_with("application/json")
                || content_type.starts_with("application/xml")
                || content_type.starts_with("text/")
        } else {
            self.body_config
                .content_types
                .iter()
                .any(|ct| content_type.contains(ct))
        }
    }

    /// Prepare body for logging (truncate, mask sensitive data)
    fn prepare_body_for_logging(&self, body: &[u8], content_type: &str) -> Option<String> {
        // Check size
        if body.len() > self.body_config.max_size {
            let truncated = &body[..self.body_config.max_size];
            if let Ok(s) = std::str::from_utf8(truncated) {
                return Some(format!("{}... [truncated, total {} bytes]", s, body.len()));
            }
            return Some(format!("[binary, {} bytes, truncated]", body.len()));
        }

        // Try to parse as string
        let body_str = match std::str::from_utf8(body) {
            Ok(s) => s,
            Err(_) => return Some(format!("[binary, {} bytes]", body.len())),
        };

        // If JSON and masking enabled, mask sensitive fields
        if self.body_config.mask_sensitive && content_type.contains("json") {
            if let Ok(mut json) = serde_json::from_str::<Value>(body_str) {
                self.mask_sensitive_fields(&mut json);
                return serde_json::to_string(&json).ok();
            }
        }

        Some(body_str.to_string())
    }

    /// Recursively mask sensitive fields in JSON
    fn mask_sensitive_fields(&self, value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, val) in map.iter_mut() {
                    let key_lower = key.to_lowercase();
                    if self
                        .body_config
                        .sensitive_fields
                        .iter()
                        .any(|f| key_lower.contains(&f.to_lowercase()))
                    {
                        *val = Value::String("***REDACTED***".to_string());
                    } else {
                        self.mask_sensitive_fields(val);
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    self.mask_sensitive_fields(item);
                }
            }
            _ => {}
        }
    }
}

impl Default for LoggingFilter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Filter for LoggingFilter {
    fn name(&self) -> &'static str {
        "logging"
    }

    async fn on_request(&self, ctx: RequestContext) -> Result<FilterAction> {
        // Store start time for duration calculation
        self.start_times.insert(ctx.id.clone(), Instant::now());

        // Log request with optional body
        let content_type = ctx.get_header("Content-Type").cloned();
        let request_body = if self.body_config.request {
            ctx.body.as_ref().and_then(|b| {
                let ct = content_type.as_deref().unwrap_or("");
                if self.should_log_content_type(ct) {
                    self.prepare_body_for_logging(b, ct)
                } else {
                    Some(format!("[{} bytes, content-type: {}]", b.len(), ct))
                }
            })
        } else {
            None
        };

        if let Some(body) = &request_body {
            tracing::info!(
                request_id = %ctx.id,
                method = %ctx.method,
                path = %ctx.path,
                client_ip = %ctx.client_ip,
                user_agent = ?ctx.get_header("User-Agent"),
                content_type = ?content_type,
                request_body = %body,
                "Incoming request"
            );
        } else {
            tracing::info!(
                request_id = %ctx.id,
                method = %ctx.method,
                path = %ctx.path,
                client_ip = %ctx.client_ip,
                user_agent = ?ctx.get_header("User-Agent"),
                "Incoming request"
            );
        }

        Ok(FilterAction::Continue(ctx))
    }

    async fn on_response(
        &self,
        request: &RequestContext,
        response: ResponseContext,
    ) -> Result<ResponseContext> {
        let duration = self
            .start_times
            .remove(&request.id)
            .map(|(_, start)| start.elapsed())
            .unwrap_or_else(|| request.start_time.elapsed());

        let duration_ms = duration.as_secs_f64() * 1000.0;

        let status = response.status_code;
        let response_size = response.body.as_ref().map(|b| b.len()).unwrap_or(0);

        // Log response with optional body
        let content_type = response.headers.get("Content-Type").cloned();
        let response_body = if self.body_config.response {
            response.body.as_ref().and_then(|b| {
                let ct = content_type.as_deref().unwrap_or("");
                if self.should_log_content_type(ct) {
                    self.prepare_body_for_logging(b, ct)
                } else {
                    Some(format!("[{} bytes, content-type: {}]", b.len(), ct))
                }
            })
        } else {
            None
        };

        // Log based on status code
        let log_fn = if status >= 500 {
            |id: &str,
             method: &str,
             path: &str,
             status: u16,
             duration_ms: f64,
             response_size: usize,
             body: Option<&String>| {
                if let Some(body) = body {
                    tracing::error!(
                        request_id = %id,
                        method = %method,
                        path = %path,
                        status = status,
                        duration_ms = duration_ms,
                        response_size = response_size,
                        response_body = %body,
                        "Request completed with server error"
                    );
                } else {
                    tracing::error!(
                        request_id = %id,
                        method = %method,
                        path = %path,
                        status = status,
                        duration_ms = duration_ms,
                        response_size = response_size,
                        "Request completed with server error"
                    );
                }
            }
        } else if status >= 400 {
            |id: &str,
             method: &str,
             path: &str,
             status: u16,
             duration_ms: f64,
             response_size: usize,
             body: Option<&String>| {
                if let Some(body) = body {
                    tracing::warn!(
                        request_id = %id,
                        method = %method,
                        path = %path,
                        status = status,
                        duration_ms = duration_ms,
                        response_size = response_size,
                        response_body = %body,
                        "Request completed with client error"
                    );
                } else {
                    tracing::warn!(
                        request_id = %id,
                        method = %method,
                        path = %path,
                        status = status,
                        duration_ms = duration_ms,
                        response_size = response_size,
                        "Request completed with client error"
                    );
                }
            }
        } else {
            |id: &str,
             method: &str,
             path: &str,
             status: u16,
             duration_ms: f64,
             response_size: usize,
             body: Option<&String>| {
                if let Some(body) = body {
                    tracing::info!(
                        request_id = %id,
                        method = %method,
                        path = %path,
                        status = status,
                        duration_ms = duration_ms,
                        response_size = response_size,
                        response_body = %body,
                        "Request completed"
                    );
                } else {
                    tracing::info!(
                        request_id = %id,
                        method = %method,
                        path = %path,
                        status = status,
                        duration_ms = duration_ms,
                        response_size = response_size,
                        "Request completed"
                    );
                }
            }
        };

        log_fn(
            &request.id,
            &request.method,
            &request.path,
            status,
            duration_ms,
            response_size,
            response_body.as_ref(),
        );

        Ok(response)
    }
}

/// Structured access log entry
#[derive(Debug, serde::Serialize)]
pub struct AccessLogEntry {
    pub timestamp: String,
    pub request_id: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub status: u16,
    pub duration_ms: f64,
    pub client_ip: String,
    pub user_agent: Option<String>,
    pub response_size: usize,
    pub auth_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
}

impl AccessLogEntry {
    pub fn from_request_response(request: &RequestContext, response: &ResponseContext) -> Self {
        Self {
            timestamp: chrono::Utc::now().to_rfc3339(),
            request_id: request.id.clone(),
            method: request.method.clone(),
            path: request.path.clone(),
            query: request.query.clone(),
            status: response.status_code,
            duration_ms: request.start_time.elapsed().as_secs_f64() * 1000.0,
            client_ip: request.client_ip.clone(),
            user_agent: request.get_header("User-Agent").cloned(),
            response_size: response.body.as_ref().map(|b| b.len()).unwrap_or(0),
            auth_identity: request.get_metadata("auth_identity").cloned(),
            request_body: None,
            response_body: None,
        }
    }

    pub fn with_bodies(
        mut self,
        request_body: Option<String>,
        response_body: Option<String>,
    ) -> Self {
        self.request_body = request_body;
        self.response_body = response_body;
        self
    }

    /// Format as Combined Log Format (CLF)
    pub fn to_combined_format(&self) -> String {
        format!(
            "{} - {} [{}] \"{} {} HTTP/1.1\" {} {} \"{}\" \"{}\"",
            self.client_ip,
            self.auth_identity.as_deref().unwrap_or("-"),
            self.timestamp,
            self.method,
            self.path,
            self.status,
            self.response_size,
            "-", // Referrer
            self.user_agent.as_deref().unwrap_or("-")
        )
    }

    /// Format as JSON
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_logging_filter() {
        let filter = LoggingFilter::new();

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));

        if let FilterAction::Continue(ctx) = result {
            let response = ResponseContext::new(200);
            let response = filter.on_response(&ctx, response).await.unwrap();
            assert_eq!(response.status_code, 200);
        }
    }

    #[tokio::test]
    async fn test_body_logging() {
        let body_config = BodyLoggingConfig {
            request: true,
            response: true,
            max_size: 1024,
            content_types: vec!["application/json".to_string()],
            mask_sensitive: true,
            sensitive_fields: vec!["password".to_string()],
        };

        let filter = LoggingFilter::with_body_config(body_config);

        let mut headers = HashMap::new();
        headers.insert("Content-Type".to_string(), "application/json".to_string());

        let mut ctx = RequestContext::new(
            "POST".to_string(),
            "/api/login".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );
        ctx.body = Some(Bytes::from(r#"{"username": "test", "password": "secret"}"#));

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[test]
    fn test_sensitive_field_masking() {
        let body_config = BodyLoggingConfig {
            request: true,
            response: true,
            max_size: 1024,
            content_types: vec!["application/json".to_string()],
            mask_sensitive: true,
            sensitive_fields: vec!["password".to_string(), "secret".to_string()],
        };

        let filter = LoggingFilter::with_body_config(body_config);

        let body = r#"{"username": "test", "password": "secret123", "data": {"secret": "hidden"}}"#;
        let result = filter.prepare_body_for_logging(body.as_bytes(), "application/json");

        assert!(result.is_some());
        let masked = result.unwrap();
        assert!(masked.contains("***REDACTED***"));
        assert!(!masked.contains("secret123"));
        assert!(!masked.contains("hidden"));
    }

    #[test]
    fn test_body_truncation() {
        let body_config = BodyLoggingConfig {
            request: true,
            response: true,
            max_size: 20,
            content_types: vec![],
            mask_sensitive: false,
            sensitive_fields: vec![],
        };

        let filter = LoggingFilter::with_body_config(body_config);

        let body = "This is a very long body that should be truncated";
        let result = filter.prepare_body_for_logging(body.as_bytes(), "text/plain");

        assert!(result.is_some());
        let truncated = result.unwrap();
        assert!(truncated.contains("truncated"));
        assert!(truncated.len() < body.len() + 50); // Allow for the truncation message
    }

    #[test]
    fn test_access_log_entry() {
        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let response = ResponseContext::new(200);

        let entry = AccessLogEntry::from_request_response(&ctx, &response);
        assert_eq!(entry.method, "GET");
        assert_eq!(entry.status, 200);

        let combined = entry.to_combined_format();
        assert!(combined.contains("192.168.1.1"));
        assert!(combined.contains("GET"));
        assert!(combined.contains("200"));
    }
}
