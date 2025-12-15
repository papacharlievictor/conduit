//! Tests for metrics collection

use conduit::metrics::Metrics;

#[test]
fn test_metrics_creation() {
    let metrics = Metrics::new();

    // Record a request to initialize the CounterVec metrics
    metrics.record_request("GET", "/api/test", 200, 0.1, 100, 200);

    let output = metrics.export();

    // Should contain metric definitions after recording
    assert!(output.contains("conduit_requests_total"));
    assert!(output.contains("conduit_requests_in_flight"));
    assert!(output.contains("conduit_request_duration_seconds"));
}

#[test]
fn test_record_request() {
    let metrics = Metrics::new();

    metrics.record_request("GET", "/api/users", 200, 0.1, 0, 1024);
    metrics.record_request("POST", "/api/users", 201, 0.2, 512, 256);
    metrics.record_request("GET", "/api/users", 500, 0.5, 0, 100);

    let output = metrics.export();

    // Should have recorded the requests
    assert!(output.contains("conduit_requests_total"));
}

#[test]
fn test_record_backend_request() {
    let metrics = Metrics::new();

    metrics.record_backend_request("backend1", 200, 0.1);
    metrics.record_backend_request("backend1", 500, 0.5);
    metrics.record_backend_request("backend2", 200, 0.2);

    let output = metrics.export();

    assert!(output.contains("conduit_backend_requests_total"));
    assert!(output.contains("conduit_backend_response_time_seconds"));
}

#[test]
fn test_record_backend_error() {
    let metrics = Metrics::new();

    metrics.record_backend_error("backend1", "connection_refused");
    metrics.record_backend_error("backend1", "timeout");
    metrics.record_backend_error("backend2", "connection_refused");

    let output = metrics.export();

    assert!(output.contains("conduit_backend_errors_total"));
}

#[test]
fn test_circuit_breaker_metrics() {
    let metrics = Metrics::new();

    metrics.update_circuit_breaker_state("backend1", 0); // Closed
    metrics.update_circuit_breaker_state("backend2", 1); // Open
    metrics.record_circuit_breaker_trip("backend2");

    let output = metrics.export();

    assert!(output.contains("conduit_circuit_breaker_state"));
    assert!(output.contains("conduit_circuit_breaker_trips_total"));
}

#[test]
fn test_rate_limit_metrics() {
    let metrics = Metrics::new();

    metrics.record_rate_limit_hit("ip_address");
    metrics.record_rate_limit_hit("api_key");
    metrics.record_rate_limit_hit("ip_address");

    let output = metrics.export();

    assert!(output.contains("conduit_rate_limit_hits_total"));
}

#[test]
fn test_connection_metrics() {
    let metrics = Metrics::new();

    metrics.connection_opened();
    metrics.connection_opened();
    metrics.connection_opened();
    metrics.connection_closed();

    let output = metrics.export();

    assert!(output.contains("conduit_active_connections"));
}

#[test]
fn test_requests_in_flight() {
    let metrics = Metrics::new();

    metrics.requests_in_flight.inc();
    metrics.requests_in_flight.inc();
    metrics.requests_in_flight.dec();

    let output = metrics.export();

    assert!(output.contains("conduit_requests_in_flight"));
}

#[test]
fn test_path_normalization() {
    let metrics = Metrics::new();

    // These should all be normalized to the same path pattern
    metrics.record_request("GET", "/api/users/123", 200, 0.1, 0, 100);
    metrics.record_request("GET", "/api/users/456", 200, 0.1, 0, 100);
    metrics.record_request("GET", "/api/users/550e8400-e29b-41d4-a716-446655440000", 200, 0.1, 0, 100);

    let output = metrics.export();

    // Should normalize IDs
    assert!(output.contains("/api/users/{id}"));
}

#[test]
fn test_multiple_status_codes() {
    let metrics = Metrics::new();

    metrics.record_request("GET", "/api/test", 200, 0.1, 0, 100);
    metrics.record_request("GET", "/api/test", 201, 0.1, 0, 100);
    metrics.record_request("GET", "/api/test", 400, 0.1, 0, 100);
    metrics.record_request("GET", "/api/test", 404, 0.1, 0, 100);
    metrics.record_request("GET", "/api/test", 500, 0.1, 0, 100);

    let output = metrics.export();

    // Should have separate counters for each status
    assert!(output.contains("200"));
    assert!(output.contains("400"));
    assert!(output.contains("500"));
}

#[test]
fn test_histogram_buckets() {
    let metrics = Metrics::new();

    // Record requests with various durations
    metrics.record_request("GET", "/api/fast", 200, 0.001, 0, 100);
    metrics.record_request("GET", "/api/medium", 200, 0.1, 0, 100);
    metrics.record_request("GET", "/api/slow", 200, 1.0, 0, 100);
    metrics.record_request("GET", "/api/very_slow", 200, 5.0, 0, 100);

    let output = metrics.export();

    // Should have histogram bucket data
    assert!(output.contains("_bucket"));
    assert!(output.contains("_sum"));
    assert!(output.contains("_count"));
}
