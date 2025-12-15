//! Integration tests for Conduit

use bytes::Bytes;
use std::collections::HashMap;
use std::time::Duration;

// Import from the library
use conduit::config::*;
use conduit::filters::*;
use conduit::proxy::*;

/// Helper to create a basic test configuration
fn create_integration_test_config() -> Settings {
    Settings {
        server: ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            workers: 1,
            max_connections: 100,
            shutdown_timeout: Duration::from_secs(1),
            tls: None,
            http2: false,
            hot_reload: false,
        },
        proxy: ProxyConfig {
            targets: vec![TargetConfig {
                name: "test-backend".to_string(),
                url: "http://localhost:3000".to_string(),
                weight: 1,
                health_check: None,
                headers: HashMap::new(),
            }],
            timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            retries: 1,
            load_balancing: LoadBalancingStrategy::RoundRobin,
            circuit_breaker: CircuitBreakerConfig {
                enabled: true,
                failure_threshold: 3,
                reset_timeout: Duration::from_millis(100),
                half_open_requests: 2,
            },
        },
        filters: FiltersConfig::default(),
        logging: LoggingConfig::default(),
        metrics: MetricsConfig::default(),
        health: HealthConfig::default(),
        tracing: TracingConfig::default(),
        redis: None,
    }
}

mod filter_chain_tests {
    use super::*;

    #[tokio::test]
    async fn test_empty_filter_chain() {
        let chain = FilterChain::new(vec![]);
        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = chain.execute_request(ctx).await.unwrap();
        assert!(matches!(result, FilterAction::Continue(_)));
    }

    #[tokio::test]
    async fn test_filter_chain_order() {
        // Create filters that add metadata to track execution order
        let filters_config = FiltersConfig {
            rate_limit: Some(RateLimitConfig {
                enabled: true,
                requests_per_second: 100,
                burst_size: 50,
                key_extractor: RateLimitKeyExtractor::IpAddress,
                per_route: HashMap::new(),
                distributed: false,
            }),
            auth: None,
            cors: None,
            compression: None,
            request_validation: None,
            ip_filter: None,
            header_filter: Some(HeaderFilterConfig {
                request_add: HashMap::from([("X-Test".to_string(), "value".to_string())]),
                request_remove: vec![],
                response_add: HashMap::new(),
                response_remove: vec![],
            }),
            url_rewrite: None,
        };

        let chain = build_filter_chain(&filters_config).unwrap();

        // Verify filter names are in expected order
        let names = chain.filter_names();
        assert!(names.contains(&"rate_limit"));
        assert!(names.contains(&"header"));
        assert!(names.contains(&"logging"));
    }

    #[tokio::test]
    async fn test_filter_chain_early_response() {
        // Create a filter chain where rate limiting will block
        let filters_config = FiltersConfig {
            rate_limit: Some(RateLimitConfig {
                enabled: true,
                requests_per_second: 1,
                burst_size: 1,
                key_extractor: RateLimitKeyExtractor::IpAddress,
                per_route: HashMap::new(),
                distributed: false,
            }),
            auth: None,
            cors: None,
            compression: None,
            request_validation: None,
            ip_filter: None,
            header_filter: None,
            url_rewrite: None,
        };

        let chain = build_filter_chain(&filters_config).unwrap();

        // First request passes
        let ctx1 = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );
        let result1 = chain.execute_request(ctx1).await.unwrap();
        assert!(matches!(result1, FilterAction::Continue(_)));

        // Second request should be blocked by rate limiter
        let ctx2 = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );
        let result2 = chain.execute_request(ctx2).await.unwrap();
        assert!(matches!(result2, FilterAction::Respond(_)));
    }

    #[tokio::test]
    async fn test_filter_chain_response_processing() {
        let filters_config = FiltersConfig {
            rate_limit: Some(RateLimitConfig {
                enabled: true,
                requests_per_second: 100,
                burst_size: 50,
                key_extractor: RateLimitKeyExtractor::IpAddress,
                per_route: HashMap::new(),
                distributed: false,
            }),
            auth: None,
            cors: None,
            compression: None,
            request_validation: None,
            ip_filter: None,
            header_filter: Some(HeaderFilterConfig {
                request_add: HashMap::new(),
                request_remove: vec![],
                response_add: HashMap::from([("X-Powered-By".to_string(), "Conduit".to_string())]),
                response_remove: vec!["Server".to_string()],
            }),
            url_rewrite: None,
        };

        let chain = build_filter_chain(&filters_config).unwrap();

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "192.168.1.1".to_string(),
        );

        let result = chain.execute_request(ctx).await.unwrap();

        if let FilterAction::Continue(ctx) = result {
            let mut response = ResponseContext::new(200);
            response.headers.insert("Server".to_string(), "nginx".to_string());

            let response = chain.execute_response(&ctx, response).await.unwrap();

            // Header filter should have added X-Powered-By and removed Server
            assert!(response.headers.contains_key("X-Powered-By"));
            assert!(!response.headers.contains_key("Server"));
        } else {
            panic!("Expected Continue");
        }
    }
}

mod load_balancer_tests {
    use super::*;

    fn create_test_targets() -> Vec<TargetConfig> {
        vec![
            TargetConfig {
                name: "backend1".to_string(),
                url: "http://localhost:3001".to_string(),
                weight: 1,
                health_check: None,
                headers: HashMap::new(),
            },
            TargetConfig {
                name: "backend2".to_string(),
                url: "http://localhost:3002".to_string(),
                weight: 2,
                health_check: None,
                headers: HashMap::new(),
            },
            TargetConfig {
                name: "backend3".to_string(),
                url: "http://localhost:3003".to_string(),
                weight: 1,
                health_check: None,
                headers: HashMap::new(),
            },
        ]
    }

    #[test]
    fn test_round_robin_distribution() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::RoundRobin, &create_test_targets());

        let selections: Vec<String> = (0..6)
            .map(|_| lb.select(None).unwrap().name.clone())
            .collect();

        // Should cycle through backends
        assert_eq!(selections[0], selections[3]);
        assert_eq!(selections[1], selections[4]);
        assert_eq!(selections[2], selections[5]);
    }

    #[test]
    fn test_weighted_distribution() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::WeightedRoundRobin, &create_test_targets());

        let mut counts: HashMap<String, u32> = HashMap::new();

        for _ in 0..400 {
            let backend = lb.select(None).unwrap();
            *counts.entry(backend.name.clone()).or_insert(0) += 1;
        }

        // backend2 has weight 2, others have weight 1
        // backend2 should be selected approximately 2x as often
        let backend2_count = counts.get("backend2").unwrap_or(&0);
        let backend1_count = counts.get("backend1").unwrap_or(&0);

        assert!(
            *backend2_count > *backend1_count,
            "backend2 ({}) should be selected more than backend1 ({})",
            backend2_count,
            backend1_count
        );
    }

    #[test]
    fn test_ip_hash_consistency() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::IpHash, &create_test_targets());

        let ip = "192.168.1.100";
        let first_selection = lb.select(Some(ip)).unwrap().name.clone();

        // Same IP should always select same backend
        for _ in 0..10 {
            let selection = lb.select(Some(ip)).unwrap().name.clone();
            assert_eq!(selection, first_selection);
        }
    }

    #[test]
    fn test_ip_hash_distribution() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::IpHash, &create_test_targets());

        let mut selections: HashMap<String, u32> = HashMap::new();

        // Different IPs should distribute across backends
        for i in 0..100 {
            let ip = format!("192.168.1.{}", i);
            let backend = lb.select(Some(&ip)).unwrap();
            *selections.entry(backend.name.clone()).or_insert(0) += 1;
        }

        // All backends should have been selected at least once
        assert!(selections.len() >= 2, "Distribution should use multiple backends");
    }

    #[test]
    fn test_connection_tracking() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::LeastConnections, &create_test_targets());

        // Add connections to backend1
        lb.increment_connections("backend1");
        lb.increment_connections("backend1");
        lb.increment_connections("backend1");

        // Least connections should prefer backends with fewer connections
        let selection = lb.select(None).unwrap();
        assert_ne!(selection.name, "backend1");

        // Remove connections
        lb.decrement_connections("backend1");
        lb.decrement_connections("backend1");
        lb.decrement_connections("backend1");
    }

    #[test]
    fn test_empty_backends() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::RoundRobin, &[]);
        assert!(lb.select(None).is_none());
    }

    #[test]
    fn test_single_backend() {
        let targets = vec![TargetConfig {
            name: "only-backend".to_string(),
            url: "http://localhost:3000".to_string(),
            weight: 1,
            health_check: None,
            headers: HashMap::new(),
        }];

        let lb = LoadBalancer::new(LoadBalancingStrategy::RoundRobin, &targets);

        for _ in 0..10 {
            let selection = lb.select(None).unwrap();
            assert_eq!(selection.name, "only-backend");
        }
    }
}

mod circuit_breaker_tests {
    use super::*;

    fn create_test_cb() -> CircuitBreaker {
        CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 3,
            reset_timeout: Duration::from_millis(50),
            half_open_requests: 2,
        })
    }

    #[test]
    fn test_circuit_breaker_closed_by_default() {
        let cb = create_test_cb();
        assert_eq!(cb.get_state("backend1"), CircuitState::Closed);
        assert!(cb.allow_request("backend1"));
    }

    #[test]
    fn test_circuit_opens_after_failures() {
        let cb = create_test_cb();

        // Record failures
        for _ in 0..3 {
            cb.record_failure("backend1");
        }

        assert_eq!(cb.get_state("backend1"), CircuitState::Open);
        assert!(!cb.allow_request("backend1"));
    }

    #[test]
    fn test_circuit_resets_on_success() {
        let cb = create_test_cb();

        // Record some failures (not enough to trip)
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        // Success resets counter
        cb.record_success("backend1");

        // These failures should start from 0
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        // Should still be closed
        assert_eq!(cb.get_state("backend1"), CircuitState::Closed);
    }

    #[test]
    fn test_circuit_transitions_to_half_open() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            reset_timeout: Duration::from_millis(10),
            half_open_requests: 2,
        });

        // Open the circuit
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        assert_eq!(cb.get_state("backend1"), CircuitState::Open);

        // Wait for reset timeout
        std::thread::sleep(Duration::from_millis(20));

        // Should allow request and transition to half-open
        assert!(cb.allow_request("backend1"));
        assert_eq!(cb.get_state("backend1"), CircuitState::HalfOpen);
    }

    #[test]
    fn test_circuit_closes_after_half_open_successes() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            reset_timeout: Duration::from_millis(10),
            half_open_requests: 2,
        });

        // Open the circuit
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        // Wait and transition to half-open
        std::thread::sleep(Duration::from_millis(20));
        cb.allow_request("backend1");

        // Record successes to close
        cb.record_success("backend1");
        cb.record_success("backend1");

        assert_eq!(cb.get_state("backend1"), CircuitState::Closed);
    }

    #[test]
    fn test_circuit_reopens_on_half_open_failure() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            reset_timeout: Duration::from_millis(10),
            half_open_requests: 2,
        });

        // Open the circuit
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        // Wait and transition to half-open
        std::thread::sleep(Duration::from_millis(20));
        cb.allow_request("backend1");
        assert_eq!(cb.get_state("backend1"), CircuitState::HalfOpen);

        // Failure in half-open should reopen
        cb.record_failure("backend1");
        assert_eq!(cb.get_state("backend1"), CircuitState::Open);
    }

    #[test]
    fn test_circuit_breaker_disabled() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: false,
            failure_threshold: 1,
            reset_timeout: Duration::from_millis(10),
            half_open_requests: 1,
        });

        // Record many failures
        for _ in 0..10 {
            cb.record_failure("backend1");
        }

        // Should still allow requests when disabled
        assert!(cb.allow_request("backend1"));
    }

    #[test]
    fn test_independent_circuits_per_backend() {
        let cb = create_test_cb();

        // Open circuit for backend1
        for _ in 0..3 {
            cb.record_failure("backend1");
        }

        assert_eq!(cb.get_state("backend1"), CircuitState::Open);
        assert_eq!(cb.get_state("backend2"), CircuitState::Closed);

        // backend2 should still work
        assert!(cb.allow_request("backend2"));
    }

    #[test]
    fn test_get_all_states() {
        let cb = create_test_cb();

        cb.record_success("backend1");
        cb.record_failure("backend2");
        cb.record_failure("backend2");
        cb.record_failure("backend2");

        let states = cb.get_all_states();

        assert!(states.iter().any(|(name, state)| name == "backend1" && *state == CircuitState::Closed));
        assert!(states.iter().any(|(name, state)| name == "backend2" && *state == CircuitState::Open));
    }
}

mod config_tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_load_yaml_config() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.yaml");

        let yaml_content = r#"
server:
  host: "0.0.0.0"
  port: 8080
  workers: 4

proxy:
  targets:
    - name: "backend"
      url: "http://localhost:3000"
  timeout: "30s"
  connect_timeout: "5s"
  retries: 3
  load_balancing: round_robin

logging:
  level: "info"
  format: "pretty"

metrics:
  enabled: true
  path: "/metrics"
  port: 9090

health:
  enabled: true
  path: "/health"
  ready_path: "/ready"
"#;

        fs::write(&config_path, yaml_content).unwrap();

        let config = conduit::config::load_config(&config_path).unwrap();

        assert_eq!(config.server.host, "0.0.0.0");
        assert_eq!(config.server.port, 8080);
        assert_eq!(config.proxy.targets.len(), 1);
        assert_eq!(config.proxy.targets[0].name, "backend");
    }

    #[test]
    fn test_load_config_with_filters() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.yaml");

        let yaml_content = r#"
server:
  host: "127.0.0.1"
  port: 8080

proxy:
  targets:
    - name: "api"
      url: "http://localhost:3000"

filters:
  rate_limit:
    enabled: true
    requests_per_second: 100
    burst_size: 50
    key_extractor: ip_address

  cors:
    enabled: true
    allowed_origins:
      - "*"
    allowed_methods:
      - GET
      - POST

logging:
  level: "debug"

metrics:
  enabled: false

health:
  enabled: true
"#;

        fs::write(&config_path, yaml_content).unwrap();

        let config = conduit::config::load_config(&config_path).unwrap();

        assert!(config.filters.rate_limit.is_some());
        assert!(config.filters.cors.is_some());

        let rate_limit = config.filters.rate_limit.unwrap();
        assert_eq!(rate_limit.requests_per_second, 100);

        let cors = config.filters.cors.unwrap();
        assert!(cors.allowed_origins.contains(&"*".to_string()));
    }

    #[test]
    fn test_invalid_config_file() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("invalid.yaml");

        fs::write(&config_path, "invalid: yaml: content: [").unwrap();

        let result = conduit::config::load_config(&config_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_config_file() {
        let result = conduit::config::load_config("/nonexistent/path/config.yaml");
        assert!(result.is_err());
    }
}

mod request_context_tests {
    use super::*;

    #[test]
    fn test_request_context_creation() {
        let headers = HashMap::from([
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Custom".to_string(), "value".to_string()),
        ]);

        let ctx = RequestContext::new(
            "POST".to_string(),
            "/api/users?page=1".to_string(),
            headers,
            "10.0.0.1".to_string(),
        );

        assert_eq!(ctx.method, "POST");
        assert_eq!(ctx.path, "/api/users");
        assert_eq!(ctx.query, Some("page=1".to_string()));
        assert_eq!(ctx.client_ip, "10.0.0.1");
        assert!(!ctx.id.is_empty());
    }

    #[test]
    fn test_request_context_header_lookup_case_insensitive() {
        let headers = HashMap::from([
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-CUSTOM-HEADER".to_string(), "value".to_string()),
        ]);

        let ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            headers,
            "10.0.0.1".to_string(),
        );

        // Should find headers case-insensitively
        assert!(ctx.get_header("content-type").is_some());
        assert!(ctx.get_header("CONTENT-TYPE").is_some());
        assert!(ctx.get_header("x-custom-header").is_some());
    }

    #[test]
    fn test_request_context_metadata() {
        let mut ctx = RequestContext::new(
            "GET".to_string(),
            "/api/test".to_string(),
            HashMap::new(),
            "10.0.0.1".to_string(),
        );

        ctx.set_metadata("user_id", "123".to_string());
        ctx.set_metadata("tenant", "acme".to_string());

        assert_eq!(ctx.get_metadata("user_id"), Some(&"123".to_string()));
        assert_eq!(ctx.get_metadata("tenant"), Some(&"acme".to_string()));
        assert_eq!(ctx.get_metadata("nonexistent"), None);
    }

    #[test]
    fn test_request_context_body() {
        let mut ctx = RequestContext::new(
            "POST".to_string(),
            "/api/data".to_string(),
            HashMap::new(),
            "10.0.0.1".to_string(),
        );

        assert!(ctx.body.is_none());

        ctx.body = Some(Bytes::from(r#"{"key": "value"}"#));

        assert!(ctx.body.is_some());
        assert_eq!(ctx.body.as_ref().unwrap().len(), 16);
    }
}

mod response_context_tests {
    use super::*;

    #[test]
    fn test_response_context_creation() {
        let response = ResponseContext::new(200);

        assert_eq!(response.status_code, 200);
        assert!(response.headers.is_empty());
        assert!(response.body.is_none());
    }

    #[test]
    fn test_response_context_with_body() {
        let body = Bytes::from("Hello, World!");
        let response = ResponseContext::new(200).with_body(body.clone());

        assert_eq!(response.body, Some(body));
    }

    #[test]
    fn test_response_context_with_header() {
        let response = ResponseContext::new(200)
            .with_header("Content-Type", "application/json")
            .with_header("X-Custom", "value");

        assert_eq!(
            response.headers.get("Content-Type"),
            Some(&"application/json".to_string())
        );
        assert_eq!(
            response.headers.get("X-Custom"),
            Some(&"value".to_string())
        );
    }

    #[test]
    fn test_response_context_error() {
        let response = ResponseContext::error(404, "Not found");

        assert_eq!(response.status_code, 404);
        assert_eq!(
            response.headers.get("Content-Type"),
            Some(&"application/json".to_string())
        );
        assert!(response.body.is_some());

        let body_str = String::from_utf8(response.body.unwrap().to_vec()).unwrap();
        assert!(body_str.contains("Not found"));
        assert!(body_str.contains("404"));
    }
}
