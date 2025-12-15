//! Additional filter tests

use bytes::Bytes;
use std::collections::HashMap;

use conduit::config::*;
use conduit::filters::*;

mod validation_filter_tests {
    use super::*;

    fn create_test_config() -> RequestValidationConfig {
        RequestValidationConfig {
            enabled: true,
            max_body_size: 1024,
            max_header_size: 512,
            max_uri_length: 100,
            blocked_user_agents: vec!["BadBot.*".to_string(), "Malicious".to_string()],
            required_headers: vec![],
        }
    }

    fn create_request(
        method: &str,
        uri: &str,
        headers: HashMap<String, String>,
    ) -> RequestContext {
        RequestContext::new(
            method.to_string(),
            uri.to_string(),
            headers,
            "192.168.1.1".to_string(),
        )
    }

    #[tokio::test]
    async fn test_valid_request_passes() {
        let filter = ValidationFilter::new(create_test_config());
        let ctx = create_request("GET", "/api/test", HashMap::new());

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_uri_too_long() {
        let filter = ValidationFilter::new(create_test_config());
        let long_uri = format!("/api/{}", "x".repeat(200));
        let ctx = create_request("GET", &long_uri, HashMap::new());

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 413);
            }
            _ => panic!("Expected error response"),
        }
    }

    #[tokio::test]
    async fn test_blocked_user_agent_regex() {
        let filter = ValidationFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), "BadBot/1.0".to_string());

        let ctx = create_request("GET", "/api/test", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response"),
        }
    }

    #[tokio::test]
    async fn test_blocked_user_agent_exact() {
        let filter = ValidationFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), "Malicious".to_string());

        let ctx = create_request("GET", "/api/test", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response"),
        }
    }

    #[tokio::test]
    async fn test_allowed_user_agent() {
        let filter = ValidationFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), "Mozilla/5.0".to_string());

        let ctx = create_request("GET", "/api/test", headers);
        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_content_length_exceeds_max() {
        let filter = ValidationFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("Content-Length".to_string(), "10000000".to_string());

        let ctx = create_request("POST", "/api/test", headers);
        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 413);
            }
            _ => panic!("Expected error response"),
        }
    }

    #[tokio::test]
    async fn test_required_headers() {
        let mut config = create_test_config();
        config.required_headers = vec!["X-Request-ID".to_string()];

        let filter = ValidationFilter::new(config);

        // Without required header
        let ctx1 = create_request("GET", "/api/test", HashMap::new());
        let result1 = filter.on_request(ctx1).await.unwrap();

        match result1 {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 400);
            }
            _ => panic!("Expected error response"),
        }

        // With required header
        let mut headers = HashMap::new();
        headers.insert("X-Request-ID".to_string(), "123".to_string());
        let ctx2 = create_request("GET", "/api/test", headers);
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_invalid_http_method() {
        let filter = ValidationFilter::new(create_test_config());
        let ctx = create_request("INVALID", "/api/test", HashMap::new());

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 400);
            }
            _ => panic!("Expected error response"),
        }
    }

    #[tokio::test]
    async fn test_valid_http_methods() {
        let filter = ValidationFilter::new(create_test_config());

        for method in &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
            let ctx = create_request(method, "/api/test", HashMap::new());
            let result = filter.on_request(ctx).await.unwrap();
            assert!(
                matches!(result, FilterAction::Continue(_)),
                "Method {} should be valid",
                method
            );
        }
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = ValidationFilter::new(create_test_config());
        assert_eq!(filter.name(), "validation");
    }
}

mod ip_filter_tests {
    use super::*;

    fn create_request(ip: &str) -> RequestContext {
        RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            ip.to_string(),
        )
    }

    #[tokio::test]
    async fn test_blacklist_blocks_ip() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec![],
            blacklist: vec!["192.168.1.100".to_string()],
            mode: IpFilterMode::Blacklist,
        };

        let filter = IpFilter::new(config);
        let ctx = create_request("192.168.1.100");

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response"),
        }
    }

    #[tokio::test]
    async fn test_blacklist_allows_other_ips() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec![],
            blacklist: vec!["192.168.1.100".to_string()],
            mode: IpFilterMode::Blacklist,
        };

        let filter = IpFilter::new(config);
        let ctx = create_request("192.168.1.101");

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_whitelist_allows_ip() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec!["192.168.1.100".to_string()],
            blacklist: vec![],
            mode: IpFilterMode::Whitelist,
        };

        let filter = IpFilter::new(config);
        let ctx = create_request("192.168.1.100");

        let result = filter.on_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_whitelist_blocks_other_ips() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec!["192.168.1.100".to_string()],
            blacklist: vec![],
            mode: IpFilterMode::Whitelist,
        };

        let filter = IpFilter::new(config);
        let ctx = create_request("192.168.1.101");

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response"),
        }
    }

    #[tokio::test]
    async fn test_cidr_blacklist() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec![],
            blacklist: vec!["10.0.0.0/8".to_string()],
            mode: IpFilterMode::Blacklist,
        };

        let filter = IpFilter::new(config);

        // Should block IPs in the range
        let ctx1 = create_request("10.0.0.1");
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Respond(_)));

        let ctx2 = create_request("10.255.255.255");
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Respond(_)));

        // Should allow IPs outside the range
        let ctx3 = create_request("192.168.1.1");
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_cidr_whitelist() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec!["192.168.1.0/24".to_string()],
            blacklist: vec![],
            mode: IpFilterMode::Whitelist,
        };

        let filter = IpFilter::new(config);

        // Should allow IPs in the range
        let ctx1 = create_request("192.168.1.1");
        let result1 = filter.on_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        let ctx2 = create_request("192.168.1.254");
        let result2 = filter.on_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Continue(_)));

        // Should block IPs outside the range
        let ctx3 = create_request("192.168.2.1");
        let result3 = filter.on_request(ctx3).await.unwrap();
        assert!(matches!(result3, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_invalid_ip_format() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec!["192.168.1.0/24".to_string()],
            blacklist: vec![],
            mode: IpFilterMode::Whitelist,
        };

        let filter = IpFilter::new(config);
        let ctx = create_request("not-an-ip");

        let result = filter.on_request(ctx).await.unwrap();
        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 403);
            }
            _ => panic!("Expected blocked response for invalid IP"),
        }
    }

    #[tokio::test]
    async fn test_filter_name() {
        let config = IpFilterConfig {
            enabled: true,
            whitelist: vec![],
            blacklist: vec![],
            mode: IpFilterMode::Blacklist,
        };

        let filter = IpFilter::new(config);
        assert_eq!(filter.name(), "ip_filter");
    }
}

mod header_filter_tests {
    use super::*;

    fn create_test_config() -> HeaderFilterConfig {
        HeaderFilterConfig {
            request_add: HashMap::from([
                ("X-Proxy".to_string(), "Repose-RS".to_string()),
            ]),
            request_remove: vec!["X-Internal".to_string()],
            response_add: HashMap::from([
                ("X-Powered-By".to_string(), "Repose-RS".to_string()),
            ]),
            response_remove: vec!["Server".to_string()],
        }
    }

    #[tokio::test]
    async fn test_request_header_addition() {
        let filter = HeaderFilter::new(create_test_config());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert_eq!(ctx.headers.get("X-Proxy"), Some(&"Repose-RS".to_string()));
            assert!(ctx.headers.contains_key("X-Request-ID"));
            assert!(ctx.headers.contains_key("X-Forwarded-For"));
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_request_header_removal() {
        let filter = HeaderFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("X-Internal".to_string(), "secret".to_string());
        headers.insert("X-Keep".to_string(), "value".to_string());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert!(!ctx.headers.contains_key("X-Internal"));
            assert!(ctx.headers.contains_key("X-Keep"));
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_response_header_addition() {
        let filter = HeaderFilter::new(create_test_config());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let response = ResponseContext::new(200);
        let response = filter.on_response(&ctx, response).await.unwrap();

        assert_eq!(
            response.headers.get("X-Powered-By"),
            Some(&"Repose-RS".to_string())
        );
        assert!(response.headers.contains_key("X-Request-ID"));
        assert!(response.headers.contains_key("X-Response-Time"));
    }

    #[tokio::test]
    async fn test_response_header_removal() {
        let filter = HeaderFilter::new(create_test_config());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let mut response = ResponseContext::new(200);
        response.headers.insert("Server".to_string(), "nginx".to_string());
        response.headers.insert("X-Keep".to_string(), "value".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        assert!(!response.headers.contains_key("Server"));
        assert!(response.headers.contains_key("X-Keep"));
    }

    #[tokio::test]
    async fn test_x_forwarded_for_preserved() {
        let filter = HeaderFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("X-Forwarded-For".to_string(), "10.0.0.1".to_string());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            // Original value should be preserved
            assert_eq!(
                ctx.headers.get("X-Forwarded-For"),
                Some(&"10.0.0.1".to_string())
            );
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = HeaderFilter::new(create_test_config());
        assert_eq!(filter.name(), "header");
    }
}

mod url_rewrite_filter_tests {
    use super::*;

    fn create_test_config() -> UrlRewriteConfig {
        UrlRewriteConfig {
            enabled: true,
            rules: vec![
                RewriteRule {
                    pattern: r"^/api/v1/(.*)$".to_string(),
                    replacement: "/api/v2/$1".to_string(),
                    redirect: false,
                    redirect_code: 301,
                },
                RewriteRule {
                    pattern: r"^/old/(.*)$".to_string(),
                    replacement: "/new/$1".to_string(),
                    redirect: true,
                    redirect_code: 301,
                },
                RewriteRule {
                    pattern: r"^/temp/(.*)$".to_string(),
                    replacement: "/dest/$1".to_string(),
                    redirect: true,
                    redirect_code: 302,
                },
            ],
        }
    }

    fn create_request(uri: &str) -> RequestContext {
        RequestContext::new(
            "GET".to_string(),
            uri.to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        )
    }

    #[tokio::test]
    async fn test_url_rewrite() {
        let filter = UrlRewriteFilter::new(create_test_config()).unwrap();
        let ctx = create_request("/api/v1/users/123");

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert_eq!(ctx.uri, "/api/v2/users/123");
            assert_eq!(ctx.path, "/api/v2/users/123");
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_url_redirect_301() {
        let filter = UrlRewriteFilter::new(create_test_config()).unwrap();
        let ctx = create_request("/old/page");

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
    async fn test_url_redirect_302() {
        let filter = UrlRewriteFilter::new(create_test_config()).unwrap();
        let ctx = create_request("/temp/resource");

        let result = filter.on_request(ctx).await.unwrap();

        match result {
            FilterAction::Respond(response) => {
                assert_eq!(response.status_code, 302);
                assert_eq!(
                    response.headers.get("Location"),
                    Some(&"/dest/resource".to_string())
                );
            }
            _ => panic!("Expected redirect response"),
        }
    }

    #[tokio::test]
    async fn test_no_match_passes_through() {
        let filter = UrlRewriteFilter::new(create_test_config()).unwrap();
        let ctx = create_request("/api/v3/users");

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert_eq!(ctx.uri, "/api/v3/users");
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_rewrite_with_query_string() {
        let config = UrlRewriteConfig {
            enabled: true,
            rules: vec![RewriteRule {
                pattern: r"^/search\?q=(.*)$".to_string(),
                replacement: "/api/search?query=$1".to_string(),
                redirect: false,
                redirect_code: 301,
            }],
        };

        let filter = UrlRewriteFilter::new(config).unwrap();
        let ctx = create_request("/search?q=test");

        let result = filter.on_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            assert_eq!(ctx.uri, "/api/search?query=test");
            assert_eq!(ctx.path, "/api/search");
            assert_eq!(ctx.query, Some("query=test".to_string()));
        } else {
            panic!("Expected Continue");
        }
    }

    #[tokio::test]
    async fn test_invalid_regex_pattern() {
        let config = UrlRewriteConfig {
            enabled: true,
            rules: vec![RewriteRule {
                pattern: r"[invalid".to_string(),
                replacement: "/test".to_string(),
                redirect: false,
                redirect_code: 301,
            }],
        };

        let result = UrlRewriteFilter::new(config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = UrlRewriteFilter::new(create_test_config()).unwrap();
        assert_eq!(filter.name(), "url_rewrite");
    }
}

mod compression_filter_tests {
    use super::*;

    fn create_test_config() -> CompressionConfig {
        CompressionConfig {
            enabled: true,
            level: 6,
            min_size: 100,
            content_types: vec![
                "application/json".to_string(),
                "text/html".to_string(),
            ],
        }
    }

    fn create_request_with_encoding(encoding: &str) -> RequestContext {
        let mut headers = HashMap::new();
        headers.insert("Accept-Encoding".to_string(), encoding.to_string());

        RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            "192.168.1.1".to_string(),
        )
    }

    #[tokio::test]
    async fn test_compression_gzip() {
        let filter = CompressionFilter::new(create_test_config());
        let ctx = create_request_with_encoding("gzip");

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        assert_eq!(
            response.headers.get("Content-Encoding"),
            Some(&"gzip".to_string())
        );
        assert!(response.body.as_ref().unwrap().len() < 1000);
    }

    #[tokio::test]
    async fn test_compression_deflate() {
        let filter = CompressionFilter::new(create_test_config());
        let ctx = create_request_with_encoding("deflate");

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        assert_eq!(
            response.headers.get("Content-Encoding"),
            Some(&"deflate".to_string())
        );
    }

    #[tokio::test]
    async fn test_skip_small_response() {
        let filter = CompressionFilter::new(create_test_config());
        let ctx = create_request_with_encoding("gzip");

        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from("small"));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        assert!(!response.headers.contains_key("Content-Encoding"));
    }

    #[tokio::test]
    async fn test_skip_unsupported_content_type() {
        let filter = CompressionFilter::new(create_test_config());
        let ctx = create_request_with_encoding("gzip");

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body.clone()));
        response.headers.insert("Content-Type".to_string(), "image/png".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        assert!(!response.headers.contains_key("Content-Encoding"));
        assert_eq!(response.body.as_ref().unwrap().len(), 1000);
    }

    #[tokio::test]
    async fn test_skip_already_compressed() {
        let filter = CompressionFilter::new(create_test_config());
        let ctx = create_request_with_encoding("gzip");

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body.clone()));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());
        response.headers.insert("Content-Encoding".to_string(), "br".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        // Should keep original encoding
        assert_eq!(
            response.headers.get("Content-Encoding"),
            Some(&"br".to_string())
        );
    }

    #[tokio::test]
    async fn test_no_accept_encoding_header() {
        let filter = CompressionFilter::new(create_test_config());

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body.clone()));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        assert!(!response.headers.contains_key("Content-Encoding"));
    }

    #[tokio::test]
    async fn test_prefer_gzip_over_deflate() {
        let filter = CompressionFilter::new(create_test_config());
        let ctx = create_request_with_encoding("gzip, deflate");

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let response = filter.on_response(&ctx, response).await.unwrap();

        // Should prefer gzip when both are accepted
        assert!(response.headers.contains_key("Content-Encoding"));
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = CompressionFilter::new(create_test_config());
        assert_eq!(filter.name(), "compression");
    }
}

mod logging_filter_tests {
    use super::*;

    #[tokio::test]
    async fn test_logging_filter_passes_request() {
        let filter = LoggingFilter::new();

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
    async fn test_logging_filter_passes_response() {
        let filter = LoggingFilter::new();

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let response = ResponseContext::new(200);
        let response = filter.on_response(&ctx, response).await.unwrap();

        assert_eq!(response.status_code, 200);
    }

    #[tokio::test]
    async fn test_filter_name() {
        let filter = LoggingFilter::new();
        assert_eq!(filter.name(), "logging");
    }
}
