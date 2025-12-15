use async_trait::async_trait;
use std::net::IpAddr;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::{IpFilterConfig, IpFilterMode};
use crate::error::Result;

/// IP address filtering filter
pub struct IpFilter {
    config: IpFilterConfig,
    whitelist: Vec<IpRange>,
    blacklist: Vec<IpRange>,
}

/// Represents an IP range (single IP or CIDR)
#[derive(Debug, Clone)]
struct IpRange {
    addr: IpAddr,
    prefix_len: u8,
}

impl IpRange {
    fn parse(s: &str) -> Option<Self> {
        if let Some((addr_str, prefix_str)) = s.split_once('/') {
            let addr: IpAddr = addr_str.parse().ok()?;
            let prefix_len: u8 = prefix_str.parse().ok()?;
            Some(IpRange { addr, prefix_len })
        } else {
            let addr: IpAddr = s.parse().ok()?;
            let prefix_len = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Some(IpRange { addr, prefix_len })
        }
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(range_ip), IpAddr::V4(check_ip)) => {
                let range_bits = u32::from(range_ip);
                let check_bits = u32::from(*check_ip);
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - self.prefix_len)
                };
                (range_bits & mask) == (check_bits & mask)
            }
            (IpAddr::V6(range_ip), IpAddr::V6(check_ip)) => {
                let range_bits = u128::from(range_ip);
                let check_bits = u128::from(*check_ip);
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - self.prefix_len)
                };
                (range_bits & mask) == (check_bits & mask)
            }
            _ => false, // IPv4 and IPv6 don't match
        }
    }
}

impl IpFilter {
    pub fn new(config: IpFilterConfig) -> Self {
        let whitelist = config
            .whitelist
            .iter()
            .filter_map(|s| IpRange::parse(s))
            .collect();

        let blacklist = config
            .blacklist
            .iter()
            .filter_map(|s| IpRange::parse(s))
            .collect();

        Self {
            config,
            whitelist,
            blacklist,
        }
    }

    /// Check if the IP is allowed
    fn is_allowed(&self, ip_str: &str) -> bool {
        let ip: IpAddr = match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => return false, // Invalid IP format
        };

        match self.config.mode {
            IpFilterMode::Whitelist => {
                // Only allow if in whitelist
                self.whitelist.iter().any(|range| range.contains(&ip))
            }
            IpFilterMode::Blacklist => {
                // Allow unless in blacklist
                !self.blacklist.iter().any(|range| range.contains(&ip))
            }
        }
    }
}

#[async_trait]
impl Filter for IpFilter {
    fn name(&self) -> &'static str {
        "ip_filter"
    }

    async fn on_request(&self, ctx: RequestContext) -> Result<FilterAction> {
        if !self.is_allowed(&ctx.client_ip) {
            tracing::warn!(
                request_id = %ctx.id,
                client_ip = %ctx.client_ip,
                mode = ?self.config.mode,
                "IP address blocked"
            );

            return Ok(FilterAction::Respond(ResponseContext::error(
                403,
                "Access denied",
            )));
        }

        Ok(FilterAction::Continue(ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_whitelist_mode() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec!["192.168.1.0/24".to_string()],
            blacklist: vec![],
            mode: IpFilterMode::Whitelist,
        };

        let filter = IpFilter::new(config);

        // Should allow IP in whitelist
        let ctx1 = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.100".to_string(),
        );
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Should block IP not in whitelist
        let ctx2 = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "10.0.0.1".to_string(),
        );
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_blacklist_mode() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec![],
            blacklist: vec!["10.0.0.0/8".to_string()],
            mode: IpFilterMode::Blacklist,
        };

        let filter = IpFilter::new(config);

        // Should allow IP not in blacklist
        let ctx1 = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Should block IP in blacklist
        let ctx2 = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "10.0.0.1".to_string(),
        );
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Respond(_)));
    }
}
