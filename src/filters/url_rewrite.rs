use async_trait::async_trait;
use regex::Regex;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::UrlRewriteConfig;
use crate::error::{ConduitError, Result};

/// Compiled rewrite rule
struct CompiledRule {
    pattern: Regex,
    replacement: String,
    redirect: bool,
    redirect_code: u16,
}

/// URL rewriting filter
pub struct UrlRewriteFilter {
    rules: Vec<CompiledRule>,
}

impl UrlRewriteFilter {
    pub fn new(config: UrlRewriteConfig) -> Result<Self> {
        let rules = config
            .rules
            .into_iter()
            .map(|rule| {
                let pattern = Regex::new(&rule.pattern).map_err(|e| {
                    ConduitError::Config(format!(
                        "Invalid rewrite pattern '{}': {}",
                        rule.pattern, e
                    ))
                })?;

                Ok(CompiledRule {
                    pattern,
                    replacement: rule.replacement,
                    redirect: rule.redirect,
                    redirect_code: rule.redirect_code,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Self { rules })
    }

    /// Apply rewrite rules to a URI
    fn apply_rules(&self, uri: &str) -> Option<(String, bool, u16)> {
        for rule in &self.rules {
            if rule.pattern.is_match(uri) {
                let new_uri = rule.pattern.replace(uri, &rule.replacement).to_string();

                if new_uri != uri {
                    return Some((new_uri, rule.redirect, rule.redirect_code));
                }
            }
        }
        None
    }
}

#[async_trait]
impl Filter for UrlRewriteFilter {
    fn name(&self) -> &'static str {
        "url_rewrite"
    }

    async fn on_request(&self, mut ctx: RequestContext) -> Result<FilterAction> {
        if let Some((new_uri, redirect, code)) = self.apply_rules(&ctx.uri) {
            if redirect {
                tracing::debug!(
                    request_id = %ctx.id,
                    original_uri = %ctx.uri,
                    new_uri = %new_uri,
                    redirect_code = code,
                    "Redirecting request"
                );

                let mut response = ResponseContext::new(code);
                response.headers.insert("Location".to_string(), new_uri);

                return Ok(FilterAction::Respond(response));
            }

            tracing::debug!(
                request_id = %ctx.id,
                original_uri = %ctx.uri,
                new_uri = %new_uri,
                "Rewriting URL"
            );

            // Update the context with new URI
            let (path, query) = match new_uri.find('?') {
                Some(pos) => (
                    new_uri[..pos].to_string(),
                    Some(new_uri[pos + 1..].to_string()),
                ),
                None => (new_uri.clone(), None),
            };

            ctx.uri = new_uri;
            ctx.path = path;
            ctx.query = query;
        }

        Ok(FilterAction::Continue(ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RewriteRule;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_url_rewrite() {
        let config = UrlRewriteConfig {
            enabled: true,
            rules: vec![
                RewriteRule {
                    pattern: r"^/api/v1/(.*)$".to_string(),
                    replacement: "/api/v2/$1".to_string(),
                    redirect: false,
                    redirect_code: 301,
                },
            ],
        };

        let filter = UrlRewriteFilter::new(config).unwrap();

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/v1/users".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert_eq!(ctx.uri, "/api/v2/users");
            assert_eq!(ctx.path, "/api/v2/users");
        } else {
            panic!("Expected Continue action");
        }
    }

    #[tokio::test]
    async fn test_url_redirect() {
        let config = UrlRewriteConfig {
            enabled: true,
            rules: vec![
                RewriteRule {
                    pattern: r"^/old/(.*)$".to_string(),
                    replacement: "/new/$1".to_string(),
                    redirect: true,
                    redirect_code: 301,
                },
            ],
        };

        let filter = UrlRewriteFilter::new(config).unwrap();

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/old/page".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 301);
                assert_eq!(
                    response.headers.get("Location"),
                    Some(&"/new/page".to_string())
                );
            }
            _ => panic!("Expected redirect response"),
        }
    }

    #[tokio::test]
    async fn test_no_match() {
        let config = UrlRewriteConfig {
            enabled: true,
            rules: vec![
                RewriteRule {
                    pattern: r"^/old/(.*)$".to_string(),
                    replacement: "/new/$1".to_string(),
                    redirect: false,
                    redirect_code: 301,
                },
            ],
        };

        let filter = UrlRewriteFilter::new(config).unwrap();

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/users".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert_eq!(ctx.uri, "/api/users");
        } else {
            panic!("Expected Continue action");
        }
    }
}
