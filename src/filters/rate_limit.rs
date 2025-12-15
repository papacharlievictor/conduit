use async_trait::async_trait;
use dashmap::DashMap;
use governor::{
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use std::num::NonZeroU32;
use std::sync::Arc;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::{RateLimitConfig, RateLimitKeyExtractor};
use crate::error::{ConduitError, Result};

type SharedRateLimiter = Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>;

/// Rate limiting filter using token bucket algorithm
pub struct RateLimitFilter {
    config: RateLimitConfig,
    global_limiter: SharedRateLimiter,
    key_limiters: DashMap<String, SharedRateLimiter>,
    default_quota: Quota,
}

impl RateLimitFilter {
    pub fn new(config: RateLimitConfig) -> Result<Self> {
        let rps = NonZeroU32::new(config.requests_per_second)
            .ok_or_else(|| ConduitError::Config("requests_per_second must be > 0".to_string()))?;

        let burst = NonZeroU32::new(config.burst_size)
            .ok_or_else(|| ConduitError::Config("burst_size must be > 0".to_string()))?;

        let quota = Quota::per_second(rps).allow_burst(burst);
        let global_limiter = Arc::new(RateLimiter::direct(quota));

        Ok(Self {
            config,
            global_limiter,
            key_limiters: DashMap::new(),
            default_quota: quota,
        })
    }

    /// Extract the rate limit key from the request
    fn extract_key(&self, ctx: &RequestContext) -> String {
        match &self.config.key_extractor {
            RateLimitKeyExtractor::IpAddress => ctx.client_ip.clone(),
            RateLimitKeyExtractor::ApiKey => ctx
                .get_header("X-API-Key")
                .cloned()
                .unwrap_or_else(|| ctx.client_ip.clone()),
            RateLimitKeyExtractor::UserId => ctx
                .get_metadata("user_id")
                .cloned()
                .unwrap_or_else(|| ctx.client_ip.clone()),
            RateLimitKeyExtractor::Custom(header) => ctx
                .get_header(header)
                .cloned()
                .unwrap_or_else(|| ctx.client_ip.clone()),
        }
    }

    /// Get or create a rate limiter for the given key
    fn get_limiter(&self, key: &str) -> SharedRateLimiter {
        if let Some(limiter) = self.key_limiters.get(key) {
            return limiter.clone();
        }

        // Check if there's a per-route limit
        let limiter = Arc::new(RateLimiter::direct(self.default_quota));
        self.key_limiters.insert(key.to_string(), limiter.clone());
        limiter
    }

    /// Check rate limit and return remaining/reset info
    fn check_limit(&self, key: &str) -> (bool, u32, u64) {
        let limiter = self.get_limiter(key);

        match limiter.check() {
            Ok(_) => {
                // Allowed - estimate remaining
                (true, self.config.burst_size - 1, 1)
            }
            Err(not_until) => {
                // Rate limited
                let wait_time = not_until.wait_time_from(governor::clock::Clock::now(&DefaultClock::default()));
                (false, 0, wait_time.as_secs())
            }
        }
    }
}

#[async_trait]
impl Filter for RateLimitFilter {
    fn name(&self) -> &'static str {
        "rate_limit"
    }

    async fn on_request(&self, mut ctx: RequestContext) -> Result<FilterAction> {
        let key = self.extract_key(&ctx);
        let (allowed, remaining, reset) = self.check_limit(&key);

        // Add rate limit headers to metadata for response
        ctx.set_metadata("x-ratelimit-limit", self.config.requests_per_second.to_string());
        ctx.set_metadata("x-ratelimit-remaining", remaining.to_string());
        ctx.set_metadata("x-ratelimit-reset", reset.to_string());

        if !allowed {
            tracing::warn!(
                key = %key,
                request_id = %ctx.id,
                "Rate limit exceeded"
            );

            let mut response = ResponseContext::error(
                429,
                "Rate limit exceeded. Please try again later.",
            );

            response.headers.insert(
                "X-RateLimit-Limit".to_string(),
                self.config.requests_per_second.to_string(),
            );
            response.headers.insert("X-RateLimit-Remaining".to_string(), "0".to_string());
            response.headers.insert("X-RateLimit-Reset".to_string(), reset.to_string());
            response.headers.insert("Retry-After".to_string(), reset.to_string());

            return Ok(FilterAction::Respond(response));
        }

        tracing::debug!(
            key = %key,
            remaining = remaining,
            "Rate limit check passed"
        );

        Ok(FilterAction::Continue(ctx))
    }

    async fn on_response(
        &self,
        request: &RequestContext,
        mut response: ResponseContext,
    ) -> Result<ResponseContext> {
        // Add rate limit headers to response
        if let Some(limit) = request.get_metadata("x-ratelimit-limit") {
            response.headers.insert("X-RateLimit-Limit".to_string(), limit.clone());
        }
        if let Some(remaining) = request.get_metadata("x-ratelimit-remaining") {
            response.headers.insert("X-RateLimit-Remaining".to_string(), remaining.clone());
        }
        if let Some(reset) = request.get_metadata("x-ratelimit-reset") {
            response.headers.insert("X-RateLimit-Reset".to_string(), reset.clone());
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn create_test_config() -> RateLimitConfig {
        RateLimitConfig {
            enabled: true,
            requests_per_second: 10,
            burst_size: 5,
            key_extractor: RateLimitKeyExtractor::IpAddress,
            per_route: HashMap::new(),
            distributed: false,
        }
    }

    fn create_request(ip: &str) -> RequestContext {
        RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            ip.to_string(),
        )
    }

    fn create_request_with_headers(ip: &str, headers: HashMap<String, String>) -> RequestContext {
        RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            ip.to_string(),
        )
    }

    #[tokio::test]
    async fn test_rate_limit_allows_within_limit() {
        let filter = RateLimitFilter::new(create_test_config()).unwrap();
        let ctx = create_request("192.168.1.1");

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_blocks_when_exceeded() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;

        let filter = RateLimitFilter::new(config).unwrap();

        // First request should pass
        let ctx1 = create_request("192.168.1.1");
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Second request should be rate limited
        let ctx2 = create_request("192.168.1.1");
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_different_ips_independent() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;

        let filter = RateLimitFilter::new(config).unwrap();

        // Request from IP 1 should pass
        let ctx1 = create_request("192.168.1.1");
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Request from IP 2 should also pass (different key)
        let ctx2 = create_request("192.168.1.2");
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        // Second request from IP 1 should be blocked
        let ctx3 = create_request("192.168.1.1");
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_response_headers() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;

        let filter = RateLimitFilter::new(config).unwrap();

        // Exhaust the rate limit
        let ctx1 = create_request("192.168.1.1");
        let _ = filter.on_request(ctx1).await.unwrap();

        // Check the rate limited response has correct headers
        let ctx2 = create_request("192.168.1.1");
        let result = filter.on_request(ctx2).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 429);
                assert!(response.headers.contains_key("X-RateLimit-Limit"));
                assert!(response.headers.contains_key("X-RateLimit-Remaining"));
                assert!(response.headers.contains_key("Retry-After"));
                assert_eq!(response.headers.get("X-RateLimit-Remaining"), Some(&"0".to_string()));
            }
            _ => panic!("Expected Respond action"),
        }
    }

    #[tokio::test]
    async fn test_rate_limit_by_api_key() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;
        config.key_extractor = RateLimitKeyExtractor::ApiKey;

        let filter = RateLimitFilter::new(config).unwrap();

        // Request with API key 1
        let mut headers1 = HashMap::new();
        headers1.insert("X-API-Key".to_string(), "key1".to_string());
        let ctx1 = create_request_with_headers("192.168.1.1", headers1.clone());
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Request with different API key should pass
        let mut headers2 = HashMap::new();
        headers2.insert("X-API-Key".to_string(), "key2".to_string());
        let ctx2 = create_request_with_headers("192.168.1.1", headers2);
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        // Second request with API key 1 should be blocked
        let ctx3 = create_request_with_headers("192.168.1.1", headers1);
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_by_custom_header() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;
        config.key_extractor = RateLimitKeyExtractor::Custom("X-Tenant-ID".to_string());

        let filter = RateLimitFilter::new(config).unwrap();

        // Request with tenant 1
        let mut headers1 = HashMap::new();
        headers1.insert("X-Tenant-ID".to_string(), "tenant1".to_string());
        let ctx1 = create_request_with_headers("192.168.1.1", headers1.clone());
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Request with different tenant should pass
        let mut headers2 = HashMap::new();
        headers2.insert("X-Tenant-ID".to_string(), "tenant2".to_string());
        let ctx2 = create_request_with_headers("192.168.1.1", headers2);
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        // Second request with tenant 1 should be blocked
        let ctx3 = create_request_with_headers("192.168.1.1", headers1);
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_fallback_to_ip_when_no_header() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;
        config.key_extractor = RateLimitKeyExtractor::ApiKey;

        let filter = RateLimitFilter::new(config).unwrap();

        // Request without API key falls back to IP
        let ctx1 = create_request("192.168.1.1");
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Second request without API key from same IP should be blocked
        let ctx2 = create_request("192.168.1.1");
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_on_response_adds_headers() {
        let filter = RateLimitFilter::new(create_test_config()).unwrap();
        let ctx = create_request("192.168.1.1");

        // Process request to set metadata
        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            let response = ResponseContext::new(200);
            let response = filter.on_response(&ctx, response).await.unwrap();

            assert!(response.headers.contains_key("X-RateLimit-Limit"));
            assert!(response.headers.contains_key("X-RateLimit-Remaining"));
            assert!(response.headers.contains_key("X-RateLimit-Reset"));
        } else {
            panic!("Expected Continue action");
        }
    }

    #[tokio::test]
    async fn test_rate_limit_burst_allows_burst_requests() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 5;

        let filter = RateLimitFilter::new(config).unwrap();

        // All burst requests should pass
        for i in 0..5 {
            let ctx = create_request("192.168.1.1");
            let result = filter.on_request(ctx).await.unwrap();
            assert!(
                matches!(result, FilterAction::Continue(_)),
                "Request {} should pass within burst",
                i
            );
        }

        // Next request should be blocked
        let ctx = create_request("192.168.1.1");
        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_rate_limit_invalid_config_zero_rps() {
        let mut config = create_test_config();
        config.requests_per_second = 0;

        let result = RateLimitFilter::new(config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_rate_limit_invalid_config_zero_burst() {
        let mut config = create_test_config();
        config.burst_size = 0;

        let result = RateLimitFilter::new(config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = RateLimitFilter::new(create_test_config()).unwrap();
        assert_eq!(filter.name(), "rate_limit");
    }

    #[tokio::test]
    async fn test_rate_limit_by_user_id() {
        let mut config = create_test_config();
        config.requests_per_second = 1;
        config.burst_size = 1;
        config.key_extractor = RateLimitKeyExtractor::UserId;

        let filter = RateLimitFilter::new(config).unwrap();

        // Request with user_id in metadata
        let mut ctx1 = create_request("192.168.1.1");
        ctx1.set_metadata("user_id", "user123".to_string());
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Request with different user_id should pass
        let mut ctx2 = create_request("192.168.1.1");
        ctx2.set_metadata("user_id", "user456".to_string());
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        // Second request with same user_id should be blocked
        let mut ctx3 = create_request("192.168.1.1");
        ctx3.set_metadata("user_id", "user123".to_string());
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }
}
