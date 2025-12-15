//! Benchmarks for Conduit

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use std::collections::HashMap;
use std::time::Duration;

use conduit::config::*;
use conduit::filters::*;
use conduit::proxy::*;

fn create_test_request() -> RequestContext {
    RequestContext::new(
        "GET".to_string(),
        "/api/users/123".to_string(),
        HashMap::from([
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-API-Key".to_string(), "test-key".to_string()),
            ("User-Agent".to_string(), "benchmark/1.0".to_string()),
        ]),
        "192.168.1.100".to_string(),
    )
}

fn create_rate_limit_filter() -> RateLimitFilter {
    RateLimitFilter::new(RateLimitConfig {
        enabled: true,
        requests_per_second: 10000,
        burst_size: 5000,
        key_extractor: RateLimitKeyExtractor::IpAddress,
        per_route: HashMap::new(),
    })
    .unwrap()
}

fn create_load_balancer() -> LoadBalancer {
    let targets = vec![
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
    ];

    LoadBalancer::new(LoadBalancingStrategy::RoundRobin, &targets)
}

fn create_circuit_breaker() -> CircuitBreaker {
    CircuitBreaker::new(CircuitBreakerConfig {
        enabled: true,
        failure_threshold: 5,
        reset_timeout: Duration::from_secs(30),
        half_open_requests: 3,
    })
}

fn benchmark_rate_limit_filter(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let filter = create_rate_limit_filter();

    let mut group = c.benchmark_group("rate_limit_filter");
    group.throughput(Throughput::Elements(1));

    group.bench_function("on_request", |b| {
        b.iter(|| {
            rt.block_on(async {
                // Use different IPs to avoid hitting the limit
                let ctx = RequestContext::new(
                    "GET".to_string(),
                    "/api/test".to_string(),
                    HashMap::new(),
                    format!("192.168.{}.{}", rand::random::<u8>(), rand::random::<u8>()),
                );
                black_box(filter.on_request(ctx).await)
            })
        })
    });

    group.finish();
}

fn benchmark_load_balancer(c: &mut Criterion) {
    let lb = create_load_balancer();

    let mut group = c.benchmark_group("load_balancer");
    group.throughput(Throughput::Elements(1));

    group.bench_function("round_robin_select", |b| {
        b.iter(|| {
            black_box(lb.select(None))
        })
    });

    group.bench_function("ip_hash_select", |b| {
        let lb = LoadBalancer::new(
            LoadBalancingStrategy::IpHash,
            &[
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
                    weight: 1,
                    health_check: None,
                    headers: HashMap::new(),
                },
            ],
        );

        b.iter(|| {
            black_box(lb.select(Some("192.168.1.100")))
        })
    });

    group.finish();
}

fn benchmark_circuit_breaker(c: &mut Criterion) {
    let cb = create_circuit_breaker();

    let mut group = c.benchmark_group("circuit_breaker");
    group.throughput(Throughput::Elements(1));

    group.bench_function("allow_request_closed", |b| {
        b.iter(|| {
            black_box(cb.allow_request("backend1"))
        })
    });

    group.bench_function("record_success", |b| {
        b.iter(|| {
            cb.record_success(black_box("backend1"))
        })
    });

    group.bench_function("record_failure", |b| {
        // Create fresh CB for each iteration to avoid opening
        let cb = create_circuit_breaker();
        b.iter(|| {
            cb.record_failure(black_box("backend-bench"))
        })
    });

    group.finish();
}

fn benchmark_request_context(c: &mut Criterion) {
    let mut group = c.benchmark_group("request_context");
    group.throughput(Throughput::Elements(1));

    group.bench_function("creation", |b| {
        b.iter(|| {
            black_box(RequestContext::new(
                "GET".to_string(),
                "/api/users/123?page=1&limit=10".to_string(),
                HashMap::from([
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("Authorization".to_string(), "Bearer token".to_string()),
                ]),
                "192.168.1.1".to_string(),
            ))
        })
    });

    group.bench_function("header_lookup", |b| {
        let ctx = create_test_request();
        b.iter(|| {
            black_box(ctx.get_header("Content-Type"))
        })
    });

    group.bench_function("metadata_set_get", |b| {
        let mut ctx = create_test_request();
        b.iter(|| {
            ctx.set_metadata("key", "value".to_string());
            black_box(ctx.get_metadata("key"))
        })
    });

    group.finish();
}

fn benchmark_filter_chain(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let filters_config = FiltersConfig {
        rate_limit: Some(RateLimitConfig {
            enabled: true,
            requests_per_second: 100000,
            burst_size: 50000,
            key_extractor: RateLimitKeyExtractor::IpAddress,
            per_route: HashMap::new(),
        }),
        auth: None,
        cors: Some(CorsConfig {
            enabled: true,
            allowed_origins: vec!["*".to_string()],
            allowed_methods: vec!["GET".to_string(), "POST".to_string()],
            allowed_headers: vec!["Content-Type".to_string()],
            expose_headers: vec![],
            max_age: 86400,
            allow_credentials: false,
        }),
        compression: None,
        request_validation: Some(RequestValidationConfig {
            enabled: true,
            max_body_size: 10 * 1024 * 1024,
            max_header_size: 8192,
            max_uri_length: 2048,
            blocked_user_agents: vec![],
            required_headers: vec![],
        }),
        ip_filter: None,
        header_filter: Some(HeaderFilterConfig {
            request_add: HashMap::from([("X-Proxy".to_string(), "Conduit".to_string())]),
            request_remove: vec![],
            response_add: HashMap::new(),
            response_remove: vec![],
        }),
        url_rewrite: None,
    };

    let chain = build_filter_chain(&filters_config).unwrap();

    let mut group = c.benchmark_group("filter_chain");
    group.throughput(Throughput::Elements(1));

    group.bench_function("execute_request_4_filters", |b| {
        b.iter(|| {
            rt.block_on(async {
                let ctx = RequestContext::new(
                    "GET".to_string(),
                    "/api/test".to_string(),
                    HashMap::new(),
                    format!("192.168.{}.{}", rand::random::<u8>(), rand::random::<u8>()),
                );
                black_box(chain.execute_request(ctx).await)
            })
        })
    });

    group.finish();
}

fn benchmark_response_context(c: &mut Criterion) {
    let mut group = c.benchmark_group("response_context");
    group.throughput(Throughput::Elements(1));

    group.bench_function("creation", |b| {
        b.iter(|| {
            black_box(ResponseContext::new(200))
        })
    });

    group.bench_function("with_body", |b| {
        b.iter(|| {
            let body = bytes::Bytes::from(vec![0u8; 1024]);
            black_box(ResponseContext::new(200).with_body(body))
        })
    });

    group.bench_function("error_response", |b| {
        b.iter(|| {
            black_box(ResponseContext::error(500, "Internal Server Error"))
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    benchmark_rate_limit_filter,
    benchmark_load_balancer,
    benchmark_circuit_breaker,
    benchmark_request_context,
    benchmark_filter_chain,
    benchmark_response_context,
);

criterion_main!(benches);
