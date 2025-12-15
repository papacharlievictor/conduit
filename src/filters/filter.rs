use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{ConduitError, Result};

/// Request context passed through the filter chain
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub id: String,
    pub method: String,
    pub uri: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub client_ip: String,
    pub start_time: std::time::Instant,
    pub metadata: HashMap<String, String>,
}

impl RequestContext {
    pub fn new(
        method: String,
        uri: String,
        headers: HashMap<String, String>,
        client_ip: String,
    ) -> Self {
        let (path, query) = match uri.find('?') {
            Some(pos) => (uri[..pos].to_string(), Some(uri[pos + 1..].to_string())),
            None => (uri.clone(), None),
        };

        Self {
            id: uuid::Uuid::new_v4().to_string(),
            method,
            uri,
            path,
            query,
            headers,
            body: None,
            client_ip,
            start_time: std::time::Instant::now(),
            metadata: HashMap::new(),
        }
    }

    /// Get a header value (case-insensitive)
    pub fn get_header(&self, name: &str) -> Option<&String> {
        let name_lower = name.to_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == name_lower)
            .map(|(_, v)| v)
    }

    /// Set a metadata value
    pub fn set_metadata(&mut self, key: &str, value: String) {
        self.metadata.insert(key.to_string(), value);
    }

    /// Get a metadata value
    pub fn get_metadata(&self, key: &str) -> Option<&String> {
        self.metadata.get(key)
    }
}

/// Response context for filter post-processing
#[derive(Debug, Clone)]
pub struct ResponseContext {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
}

impl ResponseContext {
    pub fn new(status_code: u16) -> Self {
        Self {
            status_code,
            headers: HashMap::new(),
            body: None,
        }
    }

    pub fn with_body(mut self, body: Bytes) -> Self {
        self.body = Some(body);
        self
    }

    pub fn with_header(mut self, key: &str, value: &str) -> Self {
        self.headers.insert(key.to_string(), value.to_string());
        self
    }

    /// Create an error response
    pub fn error(status: u16, message: &str) -> Self {
        let body = serde_json::json!({
            "error": {
                "status": status,
                "message": message
            }
        });

        Self {
            status_code: status,
            headers: HashMap::from([("Content-Type".to_string(), "application/json".to_string())]),
            body: Some(Bytes::from(body.to_string())),
        }
    }
}

/// Filter action indicating how to proceed
#[derive(Debug)]
pub enum FilterAction {
    /// Continue to next filter
    Continue(RequestContext),
    /// Stop and return response immediately
    Respond(ResponseContext),
    /// Modify the request and continue
    ModifyRequest(RequestContext),
}

/// Core filter trait for request/response processing
#[async_trait]
pub trait Filter: Send + Sync {
    /// Filter name for logging and debugging
    fn name(&self) -> &'static str;

    /// Process incoming request (pre-proxy)
    async fn on_request(&self, ctx: RequestContext) -> Result<FilterAction>;

    /// Process outgoing response (post-proxy)
    async fn on_response(
        &self,
        request: &RequestContext,
        response: ResponseContext,
    ) -> Result<ResponseContext> {
        // Default: pass through unchanged
        Ok(response)
    }

    /// Check if this filter should process the given request
    fn should_process(&self, _ctx: &RequestContext) -> bool {
        true
    }
}

/// Chain of filters executed in sequence
pub struct FilterChain {
    filters: Vec<Arc<dyn Filter>>,
}

impl FilterChain {
    pub fn new(filters: Vec<Arc<dyn Filter>>) -> Self {
        Self { filters }
    }

    /// Execute all filters on a request
    pub async fn execute_request(&self, mut ctx: RequestContext) -> Result<FilterAction> {
        for filter in &self.filters {
            if !filter.should_process(&ctx) {
                continue;
            }

            tracing::debug!(
                filter = filter.name(),
                request_id = %ctx.id,
                "Executing request filter"
            );

            match filter.on_request(ctx).await {
                Ok(FilterAction::Continue(new_ctx)) => {
                    ctx = new_ctx;
                }
                Ok(FilterAction::ModifyRequest(new_ctx)) => {
                    ctx = new_ctx;
                }
                Ok(FilterAction::Respond(response)) => {
                    tracing::debug!(
                        filter = filter.name(),
                        status = response.status_code,
                        "Filter returning early response"
                    );
                    return Ok(FilterAction::Respond(response));
                }
                Err(e) => {
                    tracing::error!(
                        filter = filter.name(),
                        error = %e,
                        "Filter error"
                    );
                    return Err(e);
                }
            }
        }

        Ok(FilterAction::Continue(ctx))
    }

    /// Execute all filters on a response (in reverse order)
    pub async fn execute_response(
        &self,
        request: &RequestContext,
        mut response: ResponseContext,
    ) -> Result<ResponseContext> {
        // Execute response filters in reverse order
        for filter in self.filters.iter().rev() {
            if !filter.should_process(request) {
                continue;
            }

            tracing::debug!(
                filter = filter.name(),
                request_id = %request.id,
                "Executing response filter"
            );

            response = filter.on_response(request, response).await?;
        }

        Ok(response)
    }

    /// Get filter names for debugging
    pub fn filter_names(&self) -> Vec<&'static str> {
        self.filters.iter().map(|f| f.name()).collect()
    }
}

impl Clone for FilterChain {
    fn clone(&self) -> Self {
        Self {
            filters: self.filters.clone(),
        }
    }
}
