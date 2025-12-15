//! Redis-backed distributed rate limiter using sliding window algorithm

use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Client, Script};
use std::sync::Arc;
use std::time::Duration;

use crate::config::RedisConfig;
use crate::error::{ConduitError, Result};

/// Distributed rate limiter using Redis
pub struct DistributedRateLimiter {
    conn: ConnectionManager,
    key_prefix: String,
    lua_script: Script,
}

impl DistributedRateLimiter {
    /// Create a new distributed rate limiter
    pub async fn new(config: &RedisConfig) -> Result<Self> {
        let client = Client::open(config.url.as_str())
            .map_err(|e| ConduitError::Config(format!("Failed to create Redis client: {}", e)))?;

        let conn = ConnectionManager::new(client)
            .await
            .map_err(|e| ConduitError::Internal(format!("Failed to connect to Redis: {}", e)))?;

        // Sliding window rate limiting Lua script
        // This script atomically:
        // 1. Removes expired entries from the sorted set
        // 2. Counts current entries
        // 3. If under limit, adds new entry and returns allowed
        // 4. If over limit, returns rejected
        let lua_script = Script::new(
            r#"
            local key = KEYS[1]
            local now = tonumber(ARGV[1])
            local window = tonumber(ARGV[2])
            local limit = tonumber(ARGV[3])
            local request_id = ARGV[4]

            -- Remove expired entries
            redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)

            -- Count current requests in window
            local current = redis.call('ZCARD', key)

            if current < limit then
                -- Add this request
                redis.call('ZADD', key, now, request_id)
                -- Set expiry on the key
                redis.call('PEXPIRE', key, window)
                return {1, limit - current - 1, limit}
            else
                return {0, 0, limit}
            end
            "#,
        );

        tracing::info!(url = %config.url, "Connected to Redis for distributed rate limiting");

        Ok(Self {
            conn,
            key_prefix: config.key_prefix.clone(),
            lua_script,
        })
    }

    /// Check if a request is allowed
    /// Returns (allowed, remaining, limit)
    pub async fn check(
        &self,
        key: &str,
        requests_per_second: u32,
        window_secs: u64,
    ) -> Result<RateLimitResult> {
        let full_key = format!("{}ratelimit:{}", self.key_prefix, key);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let window_ms = (window_secs * 1000) as i64;
        let limit = (requests_per_second as u64 * window_secs) as i64;
        let request_id = uuid::Uuid::new_v4().to_string();

        let mut conn = self.conn.clone();

        let result: Vec<i64> = self
            .lua_script
            .key(&full_key)
            .arg(now)
            .arg(window_ms)
            .arg(limit)
            .arg(&request_id)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| ConduitError::Internal(format!("Redis rate limit check failed: {}", e)))?;

        let allowed = result.first().copied().unwrap_or(0) == 1;
        let remaining = result.get(1).copied().unwrap_or(0) as u32;
        let limit = result.get(2).copied().unwrap_or(0) as u32;

        // Calculate reset time (end of current window)
        let reset_at = Duration::from_millis((now as u64) + (window_ms as u64));

        Ok(RateLimitResult {
            allowed,
            remaining,
            limit,
            reset_at,
        })
    }

    /// Get current count for a key (for monitoring)
    pub async fn get_count(&self, key: &str) -> Result<u64> {
        let full_key = format!("{}ratelimit:{}", self.key_prefix, key);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        let mut conn = self.conn.clone();

        // Clean up old entries first
        let _: () = conn
            .zrembyscore(&full_key, "-inf", now - 60000)
            .await
            .map_err(|e| ConduitError::Internal(format!("Redis error: {}", e)))?;

        let count: u64 = conn
            .zcard(&full_key)
            .await
            .map_err(|e| ConduitError::Internal(format!("Redis error: {}", e)))?;

        Ok(count)
    }

    /// Reset rate limit for a key
    pub async fn reset(&self, key: &str) -> Result<()> {
        let full_key = format!("{}ratelimit:{}", self.key_prefix, key);
        let mut conn = self.conn.clone();

        let _: () = conn
            .del(&full_key)
            .await
            .map_err(|e| ConduitError::Internal(format!("Redis error: {}", e)))?;

        Ok(())
    }

    /// Check Redis connection health
    pub async fn health_check(&self) -> Result<()> {
        let mut conn = self.conn.clone();
        let _: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| ConduitError::Internal(format!("Redis health check failed: {}", e)))?;
        Ok(())
    }
}

/// Result of a rate limit check
#[derive(Debug, Clone)]
pub struct RateLimitResult {
    /// Whether the request is allowed
    pub allowed: bool,
    /// Remaining requests in current window
    pub remaining: u32,
    /// Total limit
    pub limit: u32,
    /// When the rate limit resets
    pub reset_at: Duration,
}

impl RateLimitResult {
    /// Get headers for rate limit response
    pub fn headers(&self) -> Vec<(String, String)> {
        vec![
            ("X-RateLimit-Limit".to_string(), self.limit.to_string()),
            (
                "X-RateLimit-Remaining".to_string(),
                self.remaining.to_string(),
            ),
            (
                "X-RateLimit-Reset".to_string(),
                self.reset_at.as_secs().to_string(),
            ),
        ]
    }
}

/// Optional wrapper that can use either local or distributed rate limiting
pub enum RateLimiterBackend {
    Local,
    Distributed(Arc<DistributedRateLimiter>),
}

impl RateLimiterBackend {
    /// Create distributed backend if Redis is configured
    pub async fn new(redis_config: Option<&RedisConfig>, distributed: bool) -> Result<Self> {
        if distributed {
            match redis_config {
                Some(config) => {
                    let limiter = DistributedRateLimiter::new(config).await?;
                    Ok(RateLimiterBackend::Distributed(Arc::new(limiter)))
                }
                None => {
                    tracing::warn!("Distributed rate limiting enabled but Redis not configured, falling back to local");
                    Ok(RateLimiterBackend::Local)
                }
            }
        } else {
            Ok(RateLimiterBackend::Local)
        }
    }

    pub fn is_distributed(&self) -> bool {
        matches!(self, RateLimiterBackend::Distributed(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Note: These tests require a running Redis instance
    // Run with: cargo test -- --ignored distributed

    #[tokio::test]
    #[ignore]
    async fn test_distributed_rate_limiter() {
        let config = RedisConfig::default();
        let limiter = DistributedRateLimiter::new(&config).await.unwrap();

        // Reset the key first
        limiter.reset("test-key").await.unwrap();

        // First request should be allowed
        let result = limiter.check("test-key", 10, 1).await.unwrap();
        assert!(result.allowed);
        assert!(result.remaining > 0);
    }

    #[tokio::test]
    #[ignore]
    async fn test_rate_limit_exceeded() {
        let config = RedisConfig::default();
        let limiter = DistributedRateLimiter::new(&config).await.unwrap();

        // Reset the key first
        limiter.reset("test-exceed").await.unwrap();

        // Make requests up to the limit
        for i in 0..5 {
            let result = limiter.check("test-exceed", 5, 1).await.unwrap();
            if i < 5 {
                assert!(result.allowed, "Request {} should be allowed", i);
            }
        }

        // Next request should be denied
        let result = limiter.check("test-exceed", 5, 1).await.unwrap();
        assert!(!result.allowed);
    }

    #[tokio::test]
    #[ignore]
    async fn test_health_check() {
        let config = RedisConfig::default();
        let limiter = DistributedRateLimiter::new(&config).await.unwrap();

        let result = limiter.health_check().await;
        assert!(result.is_ok());
    }
}
