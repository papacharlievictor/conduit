use prometheus::{
    Counter, CounterVec, Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, Opts,
    Registry, TextEncoder,
};
use std::sync::Arc;

/// Prometheus metrics for the proxy
pub struct Metrics {
    registry: Registry,

    // Request metrics
    pub requests_total: CounterVec,
    pub requests_in_flight: Gauge,
    pub request_duration_seconds: HistogramVec,
    pub request_size_bytes: HistogramVec,
    pub response_size_bytes: HistogramVec,

    // Backend metrics
    pub backend_requests_total: CounterVec,
    pub backend_errors_total: CounterVec,
    pub backend_response_time_seconds: HistogramVec,

    // Circuit breaker metrics
    pub circuit_breaker_state: GaugeVec,
    pub circuit_breaker_trips_total: CounterVec,

    // Rate limiting metrics
    pub rate_limit_hits_total: CounterVec,

    // Connection metrics
    pub active_connections: Gauge,

    // System metrics
    pub uptime_seconds: Counter,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        // Request metrics
        let requests_total = CounterVec::new(
            Opts::new("conduit_requests_total", "Total number of requests"),
            &["method", "path", "status"],
        )
        .unwrap();

        let requests_in_flight = Gauge::new(
            "conduit_requests_in_flight",
            "Number of requests currently being processed",
        )
        .unwrap();

        let request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "conduit_request_duration_seconds",
                "Request duration in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
            &["method", "path"],
        )
        .unwrap();

        let request_size_bytes = HistogramVec::new(
            HistogramOpts::new("conduit_request_size_bytes", "Request body size in bytes")
                .buckets(vec![
                    100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0,
                ]),
            &["method"],
        )
        .unwrap();

        let response_size_bytes = HistogramVec::new(
            HistogramOpts::new("conduit_response_size_bytes", "Response body size in bytes")
                .buckets(vec![
                    100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0,
                ]),
            &["status"],
        )
        .unwrap();

        // Backend metrics
        let backend_requests_total = CounterVec::new(
            Opts::new(
                "conduit_backend_requests_total",
                "Total requests to backend",
            ),
            &["backend", "status"],
        )
        .unwrap();

        let backend_errors_total = CounterVec::new(
            Opts::new("conduit_backend_errors_total", "Total backend errors"),
            &["backend", "error_type"],
        )
        .unwrap();

        let backend_response_time_seconds = HistogramVec::new(
            HistogramOpts::new(
                "conduit_backend_response_time_seconds",
                "Backend response time in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]),
            &["backend"],
        )
        .unwrap();

        // Circuit breaker metrics
        let circuit_breaker_state = GaugeVec::new(
            Opts::new(
                "conduit_circuit_breaker_state",
                "Circuit breaker state (0=closed, 1=open, 2=half-open)",
            ),
            &["backend"],
        )
        .unwrap();

        let circuit_breaker_trips_total = CounterVec::new(
            Opts::new(
                "conduit_circuit_breaker_trips_total",
                "Total circuit breaker trips",
            ),
            &["backend"],
        )
        .unwrap();

        // Rate limiting metrics
        let rate_limit_hits_total = CounterVec::new(
            Opts::new(
                "conduit_rate_limit_hits_total",
                "Total rate limit hits",
            ),
            &["key_type"],
        )
        .unwrap();

        // Connection metrics
        let active_connections = Gauge::new(
            "conduit_active_connections",
            "Number of active connections",
        )
        .unwrap();

        // System metrics
        let uptime_seconds = Counter::new(
            "conduit_uptime_seconds",
            "Server uptime in seconds",
        )
        .unwrap();

        // Register all metrics
        registry.register(Box::new(requests_total.clone())).unwrap();
        registry.register(Box::new(requests_in_flight.clone())).unwrap();
        registry.register(Box::new(request_duration_seconds.clone())).unwrap();
        registry.register(Box::new(request_size_bytes.clone())).unwrap();
        registry.register(Box::new(response_size_bytes.clone())).unwrap();
        registry.register(Box::new(backend_requests_total.clone())).unwrap();
        registry.register(Box::new(backend_errors_total.clone())).unwrap();
        registry.register(Box::new(backend_response_time_seconds.clone())).unwrap();
        registry.register(Box::new(circuit_breaker_state.clone())).unwrap();
        registry.register(Box::new(circuit_breaker_trips_total.clone())).unwrap();
        registry.register(Box::new(rate_limit_hits_total.clone())).unwrap();
        registry.register(Box::new(active_connections.clone())).unwrap();
        registry.register(Box::new(uptime_seconds.clone())).unwrap();

        Self {
            registry,
            requests_total,
            requests_in_flight,
            request_duration_seconds,
            request_size_bytes,
            response_size_bytes,
            backend_requests_total,
            backend_errors_total,
            backend_response_time_seconds,
            circuit_breaker_state,
            circuit_breaker_trips_total,
            rate_limit_hits_total,
            active_connections,
            uptime_seconds,
        }
    }

    /// Record a completed request
    pub fn record_request(
        &self,
        method: &str,
        path: &str,
        status: u16,
        duration_seconds: f64,
        request_size: usize,
        response_size: usize,
    ) {
        let status_str = status.to_string();
        let normalized_path = normalize_path(path);

        self.requests_total
            .with_label_values(&[method, &normalized_path, &status_str])
            .inc();

        self.request_duration_seconds
            .with_label_values(&[method, &normalized_path])
            .observe(duration_seconds);

        self.request_size_bytes
            .with_label_values(&[method])
            .observe(request_size as f64);

        self.response_size_bytes
            .with_label_values(&[&status_str])
            .observe(response_size as f64);
    }

    /// Record a backend request
    pub fn record_backend_request(
        &self,
        backend: &str,
        status: u16,
        duration_seconds: f64,
    ) {
        let status_str = status.to_string();

        self.backend_requests_total
            .with_label_values(&[backend, &status_str])
            .inc();

        self.backend_response_time_seconds
            .with_label_values(&[backend])
            .observe(duration_seconds);
    }

    /// Record a backend error
    pub fn record_backend_error(&self, backend: &str, error_type: &str) {
        self.backend_errors_total
            .with_label_values(&[backend, error_type])
            .inc();
    }

    /// Update circuit breaker state
    pub fn update_circuit_breaker_state(&self, backend: &str, state: u8) {
        self.circuit_breaker_state
            .with_label_values(&[backend])
            .set(state as f64);
    }

    /// Record circuit breaker trip
    pub fn record_circuit_breaker_trip(&self, backend: &str) {
        self.circuit_breaker_trips_total
            .with_label_values(&[backend])
            .inc();
    }

    /// Record rate limit hit
    pub fn record_rate_limit_hit(&self, key_type: &str) {
        self.rate_limit_hits_total
            .with_label_values(&[key_type])
            .inc();
    }

    /// Increment active connections
    pub fn connection_opened(&self) {
        self.active_connections.inc();
    }

    /// Decrement active connections
    pub fn connection_closed(&self) {
        self.active_connections.dec();
    }

    /// Get Prometheus metrics output
    pub fn export(&self) -> String {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buffer = Vec::new();
        encoder.encode(&metric_families, &mut buffer).unwrap();
        String::from_utf8(buffer).unwrap()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Normalize path for metrics (replace IDs with placeholders)
fn normalize_path(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    let normalized: Vec<String> = parts
        .iter()
        .map(|part| {
            // Replace UUIDs
            if is_uuid(part) {
                "{id}".to_string()
            }
            // Replace numeric IDs
            else if part.parse::<i64>().is_ok() && !part.is_empty() {
                "{id}".to_string()
            } else {
                (*part).to_string()
            }
        })
        .collect();

    normalized.join("/")
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    s.chars()
        .enumerate()
        .all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Shared metrics instance
pub type SharedMetrics = Arc<Metrics>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_path() {
        assert_eq!(
            normalize_path("/api/users/123/profile"),
            "/api/users/{id}/profile"
        );

        assert_eq!(
            normalize_path("/api/items/550e8400-e29b-41d4-a716-446655440000"),
            "/api/items/{id}"
        );

        assert_eq!(normalize_path("/health"), "/health");
    }

    #[test]
    fn test_metrics_recording() {
        let metrics = Metrics::new();

        metrics.record_request("GET", "/api/users", 200, 0.1, 0, 1000);

        let output = metrics.export();
        assert!(output.contains("conduit_requests_total"));
        assert!(output.contains("conduit_request_duration_seconds"));
    }
}
