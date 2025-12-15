//! OpenTelemetry tracing integration

use opentelemetry::{global, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{RandomIdGenerator, Sampler};
use opentelemetry_sdk::Resource;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use crate::config::TracingConfig;
use crate::error::{ConduitError, Result};

/// Initialize OpenTelemetry tracing
pub fn init_tracing(config: &TracingConfig, log_level: &str) -> Result<()> {
    if !config.enabled {
        // Just set up basic tracing without OpenTelemetry
        init_basic_tracing(log_level)?;
        return Ok(());
    }

    // Set up trace context propagation
    global::set_text_map_propagator(TraceContextPropagator::new());

    // Configure OTLP exporter
    let exporter = opentelemetry_otlp::new_exporter()
        .tonic()
        .with_endpoint(&config.otlp_endpoint);

    // Create tracer provider
    let sampler = if config.sample_rate >= 1.0 {
        Sampler::AlwaysOn
    } else if config.sample_rate <= 0.0 {
        Sampler::AlwaysOff
    } else {
        Sampler::TraceIdRatioBased(config.sample_rate)
    };

    let tracer = opentelemetry_otlp::new_pipeline()
        .tracing()
        .with_exporter(exporter)
        .with_trace_config(
            opentelemetry_sdk::trace::Config::default()
                .with_sampler(sampler)
                .with_id_generator(RandomIdGenerator::default())
                .with_resource(Resource::new(vec![KeyValue::new(
                    "service.name",
                    config.service_name.clone(),
                )])),
        )
        .install_batch(opentelemetry_sdk::runtime::Tokio)
        .map_err(|e| ConduitError::Config(format!("Failed to initialize OpenTelemetry: {}", e)))?;

    // Create OpenTelemetry tracing layer
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

    // Set up env filter
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));

    // Combine layers
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .with(otel_layer)
        .init();

    tracing::info!(
        endpoint = %config.otlp_endpoint,
        service = %config.service_name,
        sample_rate = config.sample_rate,
        "OpenTelemetry tracing initialized"
    );

    Ok(())
}

/// Initialize basic tracing without OpenTelemetry
fn init_basic_tracing(log_level: &str) -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();

    Ok(())
}

/// Shutdown OpenTelemetry (flush pending traces)
pub fn shutdown_tracing() {
    global::shutdown_tracer_provider();
    tracing::info!("OpenTelemetry tracing shut down");
}

/// Extract trace context from headers
pub fn extract_trace_context(headers: &std::collections::HashMap<String, String>) -> Option<String> {
    // W3C Trace Context header
    headers.get("traceparent").cloned()
}

/// Create trace context headers for propagation
pub fn create_trace_headers() -> Vec<(String, String)> {
    use opentelemetry::trace::TraceContextExt;

    let cx = opentelemetry::Context::current();
    let span = cx.span();
    let span_context = span.span_context();

    if span_context.is_valid() {
        vec![
            (
                "traceparent".to_string(),
                format!(
                    "00-{}-{}-{:02x}",
                    span_context.trace_id(),
                    span_context.span_id(),
                    span_context.trace_flags().to_u8()
                ),
            ),
        ]
    } else {
        vec![]
    }
}

/// Span extension trait for adding common attributes
pub trait SpanExt {
    fn record_request(&self, method: &str, path: &str, client_ip: &str);
    fn record_response(&self, status: u16, duration_ms: f64);
    fn record_error(&self, error: &str);
}

impl SpanExt for tracing::Span {
    fn record_request(&self, method: &str, path: &str, client_ip: &str) {
        self.record("http.method", method);
        self.record("http.target", path);
        self.record("net.peer.ip", client_ip);
    }

    fn record_response(&self, status: u16, duration_ms: f64) {
        self.record("http.status_code", status as i64);
        self.record("duration_ms", duration_ms);
    }

    fn record_error(&self, error: &str) {
        self.record("error", true);
        self.record("error.message", error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_trace_context() {
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "traceparent".to_string(),
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string(),
        );

        let ctx = extract_trace_context(&headers);
        assert!(ctx.is_some());
    }

    #[test]
    fn test_extract_trace_context_missing() {
        let headers = std::collections::HashMap::new();
        let ctx = extract_trace_context(&headers);
        assert!(ctx.is_none());
    }
}
