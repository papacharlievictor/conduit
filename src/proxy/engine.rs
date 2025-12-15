use bytes::Bytes;
use reqwest::Client;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use super::{CircuitBreaker, LoadBalancer};
use crate::config::ProxyConfig;
use crate::error::{ConduitError, Result};
use crate::filters::{FilterAction, FilterChain, RequestContext, ResponseContext};

/// Main proxy engine handling request forwarding
pub struct ProxyEngine {
    client: Client,
    load_balancer: Arc<LoadBalancer>,
    circuit_breaker: Arc<CircuitBreaker>,
    filter_chain: Arc<FilterChain>,
    config: ProxyConfig,
}

impl ProxyEngine {
    pub fn new(
        config: ProxyConfig,
        filter_chain: FilterChain,
    ) -> Result<Self> {
        let client = Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .pool_max_idle_per_host(100)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| ConduitError::Config(format!("Failed to create HTTP client: {}", e)))?;

        let load_balancer = Arc::new(LoadBalancer::new(
            config.load_balancing.clone(),
            &config.targets,
        ));

        let circuit_breaker = Arc::new(CircuitBreaker::new(config.circuit_breaker.clone()));

        Ok(Self {
            client,
            load_balancer,
            circuit_breaker,
            filter_chain: Arc::new(filter_chain),
            config,
        })
    }

    /// Process an incoming request through filters and proxy
    pub async fn handle_request(&self, ctx: RequestContext) -> Result<ResponseContext> {
        // Execute request filters
        let ctx = match self.filter_chain.execute_request(ctx).await? {
            FilterAction::Continue(ctx) => ctx,
            FilterAction::ModifyRequest(ctx) => ctx,
            FilterAction::Respond(response) => {
                // Filter returned early response (e.g., auth failure, rate limit)
                return Ok(response);
            }
        };

        // Proxy the request with retries
        let mut last_error = None;
        let mut attempts = 0;

        while attempts <= self.config.retries {
            attempts += 1;

            // Select a backend
            let backend = match self.load_balancer.select(Some(&ctx.client_ip)) {
                Some(b) => b,
                None => {
                    return Ok(ResponseContext::error(503, "No backends available"));
                }
            };

            // Check circuit breaker
            if !self.circuit_breaker.allow_request(&backend.name) {
                tracing::debug!(
                    backend = %backend.name,
                    "Circuit breaker open, skipping backend"
                );
                continue;
            }

            // Track connection
            self.load_balancer.increment_connections(&backend.name);

            match self.proxy_to_backend(&ctx, &backend).await {
                Ok(response) => {
                    self.load_balancer.decrement_connections(&backend.name);

                    // Record success if not a server error
                    if response.status_code < 500 {
                        self.circuit_breaker.record_success(&backend.name);
                    } else {
                        self.circuit_breaker.record_failure(&backend.name);
                    }

                    // Execute response filters
                    let response = self.filter_chain.execute_response(&ctx, response).await?;
                    return Ok(response);
                }
                Err(e) => {
                    self.load_balancer.decrement_connections(&backend.name);
                    self.circuit_breaker.record_failure(&backend.name);

                    tracing::warn!(
                        backend = %backend.name,
                        error = %e,
                        attempt = attempts,
                        "Proxy request failed"
                    );

                    last_error = Some(e);
                }
            }
        }

        // All retries exhausted
        let error_msg = last_error
            .map(|e| format!("All backends failed: {}", e))
            .unwrap_or_else(|| "All backends unavailable".to_string());

        let response = ResponseContext::error(502, &error_msg);
        let response = self.filter_chain.execute_response(&ctx, response).await?;
        Ok(response)
    }

    /// Proxy request to a specific backend
    async fn proxy_to_backend(
        &self,
        ctx: &RequestContext,
        backend: &super::Backend,
    ) -> Result<ResponseContext> {
        let url = format!("{}{}", backend.url.trim_end_matches('/'), ctx.uri);

        tracing::debug!(
            request_id = %ctx.id,
            backend = %backend.name,
            url = %url,
            "Proxying request"
        );

        // Build the request
        let mut request = match ctx.method.as_str() {
            "GET" => self.client.get(&url),
            "POST" => self.client.post(&url),
            "PUT" => self.client.put(&url),
            "DELETE" => self.client.delete(&url),
            "PATCH" => self.client.patch(&url),
            "HEAD" => self.client.head(&url),
            method => {
                return Err(ConduitError::Proxy(format!(
                    "Unsupported HTTP method: {}",
                    method
                )));
            }
        };

        // Copy headers (excluding hop-by-hop headers)
        for (key, value) in &ctx.headers {
            if !is_hop_by_hop_header(key) {
                request = request.header(key, value);
            }
        }

        // Add body if present
        if let Some(ref body) = ctx.body {
            request = request.body(body.clone());
        }

        // Execute request
        let response = request
            .send()
            .await
            .map_err(|e| ConduitError::Upstream(format!("Backend request failed: {}", e)))?;

        // Build response context
        let status = response.status().as_u16();
        let mut headers = HashMap::new();

        for (key, value) in response.headers() {
            if let Ok(v) = value.to_str() {
                headers.insert(key.as_str().to_string(), v.to_string());
            }
        }

        let body = response
            .bytes()
            .await
            .map_err(|e| ConduitError::Upstream(format!("Failed to read response body: {}", e)))?;

        let mut response_ctx = ResponseContext::new(status);
        response_ctx.headers = headers;
        response_ctx.body = Some(body);

        Ok(response_ctx)
    }

    /// Get load balancer reference
    pub fn load_balancer(&self) -> &Arc<LoadBalancer> {
        &self.load_balancer
    }

    /// Get circuit breaker reference
    pub fn circuit_breaker(&self) -> &Arc<CircuitBreaker> {
        &self.circuit_breaker
    }
}

/// Check if header is hop-by-hop (should not be forwarded)
fn is_hop_by_hop_header(header: &str) -> bool {
    matches!(
        header.to_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Builder for ProxyEngine
pub struct ProxyEngineBuilder {
    config: Option<ProxyConfig>,
    filter_chain: Option<FilterChain>,
}

impl ProxyEngineBuilder {
    pub fn new() -> Self {
        Self {
            config: None,
            filter_chain: None,
        }
    }

    pub fn config(mut self, config: ProxyConfig) -> Self {
        self.config = Some(config);
        self
    }

    pub fn filter_chain(mut self, chain: FilterChain) -> Self {
        self.filter_chain = Some(chain);
        self
    }

    pub fn build(self) -> Result<ProxyEngine> {
        let config = self
            .config
            .ok_or_else(|| ConduitError::Config("Proxy config required".to_string()))?;
        let filter_chain = self.filter_chain.unwrap_or_else(|| FilterChain::new(vec![]));

        ProxyEngine::new(config, filter_chain)
    }
}

impl Default for ProxyEngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CircuitBreakerConfig, LoadBalancingStrategy, TargetConfig};

    fn create_test_config() -> ProxyConfig {
        ProxyConfig {
            targets: vec![TargetConfig {
                name: "test".to_string(),
                url: "http://httpbin.org".to_string(),
                weight: 1,
                health_check: None,
                headers: HashMap::new(),
            }],
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            retries: 2,
            load_balancing: LoadBalancingStrategy::RoundRobin,
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }

    #[test]
    fn test_engine_builder() {
        let config = create_test_config();
        let engine = ProxyEngineBuilder::new()
            .config(config)
            .build()
            .unwrap();

        assert_eq!(engine.load_balancer.backends().len(), 1);
    }
}
