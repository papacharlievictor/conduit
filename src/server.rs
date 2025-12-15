//! Conduit HTTP/HTTPS server with HTTP/1.1 and HTTP/2 support

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{body::Incoming, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::config::Settings;
use crate::error::{ConduitError, Result};
use crate::filters::{build_filter_chain, RequestContext, ResponseContext};
use crate::health::{HealthChecker, HealthResponse, ReadyResponse};
use crate::metrics::{Metrics, SharedMetrics};
use crate::proxy::ProxyEngine;
use crate::tls::create_tls_acceptor;

/// Main Conduit server
pub struct Server {
    config: Settings,
    proxy_engine: Arc<ProxyEngine>,
    metrics: SharedMetrics,
    health_checker: Arc<HealthChecker>,
    start_time: Instant,
    tls_acceptor: Option<TlsAcceptor>,
}

impl Server {
    /// Create a new server instance
    pub fn new(config: Settings) -> Result<Self> {
        // Build filter chain from config
        let filter_chain = build_filter_chain(&config.filters)?;

        // Create proxy engine
        let proxy_engine = ProxyEngine::new(config.proxy.clone(), filter_chain)?;

        // Create metrics
        let metrics = Arc::new(Metrics::new());

        // Create health checker
        let mut health_checker = HealthChecker::new();
        for target in &config.proxy.targets {
            if let Some(ref hc_config) = target.health_check {
                health_checker.add_backend(
                    target.name.clone(),
                    target.url.clone(),
                    hc_config.clone(),
                );
            }
        }

        // Setup TLS if configured
        let tls_acceptor = if let Some(ref tls_config) = config.server.tls {
            Some(create_tls_acceptor(tls_config)?)
        } else {
            None
        };

        Ok(Self {
            config,
            proxy_engine: Arc::new(proxy_engine),
            metrics,
            health_checker: Arc::new(health_checker),
            start_time: Instant::now(),
            tls_acceptor,
        })
    }

    /// Start the server
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        let addr: SocketAddr = format!("{}:{}", self.config.server.host, self.config.server.port)
            .parse()
            .map_err(|e| ConduitError::Config(format!("Invalid address: {}", e)))?;

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| ConduitError::Io(e))?;

        let protocol = if self.tls_acceptor.is_some() {
            "HTTPS"
        } else {
            "HTTP"
        };
        let http2_enabled = self.config.server.http2;

        tracing::info!(
            address = %addr,
            protocol = %protocol,
            http2 = http2_enabled,
            "Server listening"
        );

        // Clone Arc references for the service
        let proxy_engine = self.proxy_engine.clone();
        let metrics = self.metrics.clone();
        let health_checker = self.health_checker.clone();
        let config = self.config.clone();
        let start_time = self.start_time;
        let tls_acceptor = self.tls_acceptor.clone();

        loop {
            tokio::select! {
                result = listener.accept() => {
                    let (stream, remote_addr) = match result {
                        Ok(conn) => conn,
                        Err(e) => {
                            tracing::error!(error = %e, "Failed to accept connection");
                            continue;
                        }
                    };

                    let proxy = proxy_engine.clone();
                    let metrics_for_service = metrics.clone();
                    let metrics_for_tracking = metrics.clone();
                    let health_checker = health_checker.clone();
                    let config = config.clone();
                    let tls_acceptor = tls_acceptor.clone();

                    metrics.connection_opened();

                    tokio::spawn(async move {
                        let result = if let Some(acceptor) = tls_acceptor {
                            // TLS connection
                            match acceptor.accept(stream).await {
                                Ok(tls_stream) => {
                                    let io = TokioIo::new(tls_stream);
                                    serve_http1_connection(
                                        io,
                                        remote_addr,
                                        proxy,
                                        metrics_for_service,
                                        health_checker,
                                        config,
                                        start_time,
                                    ).await
                                }
                                Err(e) => {
                                    tracing::debug!(error = %e, "TLS handshake failed");
                                    Ok(())
                                }
                            }
                        } else {
                            // Plain HTTP connection
                            let io = TokioIo::new(stream);
                            serve_http1_connection(
                                io,
                                remote_addr,
                                proxy,
                                metrics_for_service,
                                health_checker,
                                config,
                                start_time,
                            ).await
                        };

                        if let Err(e) = result {
                            tracing::debug!(error = %e, "Connection error");
                        }

                        metrics_for_tracking.connection_closed();
                    });
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("Shutdown signal received");
                        break;
                    }
                }
            }
        }

        // Graceful shutdown - wait for in-flight requests
        tracing::info!("Waiting for in-flight requests to complete...");
        tokio::time::sleep(self.config.server.shutdown_timeout).await;

        tracing::info!("Server stopped");
        Ok(())
    }
}

/// Serve a connection with HTTP/1.1
async fn serve_http1_connection<I>(
    io: TokioIo<I>,
    remote_addr: SocketAddr,
    proxy_engine: Arc<ProxyEngine>,
    metrics: SharedMetrics,
    health_checker: Arc<HealthChecker>,
    config: Settings,
    start_time: Instant,
) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| {
        handle_request(
            req,
            remote_addr,
            proxy_engine.clone(),
            metrics.clone(),
            health_checker.clone(),
            config.clone(),
            start_time,
        )
    });

    http1::Builder::new()
        .serve_connection(io, service)
        .await
        .map_err(|e| ConduitError::Internal(format!("HTTP/1.1 connection error: {}", e)))?;

    Ok(())
}

/// Handle an incoming HTTP request
async fn handle_request(
    req: Request<Incoming>,
    remote_addr: SocketAddr,
    proxy_engine: Arc<ProxyEngine>,
    metrics: SharedMetrics,
    health_checker: Arc<HealthChecker>,
    config: Settings,
    start_time: Instant,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    let request_start = Instant::now();
    metrics.requests_in_flight.inc();

    let path = req.uri().path().to_string();

    // Handle internal endpoints
    if config.health.enabled {
        if path == config.health.path {
            let response = handle_health(&health_checker, start_time).await;
            metrics.requests_in_flight.dec();
            return Ok(response);
        }

        if path == config.health.ready_path {
            let response = handle_ready(&health_checker).await;
            metrics.requests_in_flight.dec();
            return Ok(response);
        }
    }

    if config.metrics.enabled && path == config.metrics.path {
        let response = handle_metrics(&metrics);
        metrics.requests_in_flight.dec();
        return Ok(response);
    }

    // Convert hyper request to our RequestContext
    let method = req.method().to_string();
    let uri = req.uri().to_string();
    let client_ip = remote_addr.ip().to_string();

    let mut headers = HashMap::new();
    for (name, value) in req.headers() {
        if let Ok(v) = value.to_str() {
            headers.insert(name.as_str().to_string(), v.to_string());
        }
    }

    let mut ctx = RequestContext::new(method.clone(), uri, headers, client_ip);

    // Read body if present
    let body_bytes = match req.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to read request body");
            metrics.requests_in_flight.dec();
            return Ok(error_response(400, "Failed to read request body"));
        }
    };

    let request_size = body_bytes.len();
    if !body_bytes.is_empty() {
        ctx.body = Some(body_bytes);
    }

    // Process through proxy engine
    let result = proxy_engine.handle_request(ctx).await;

    let response = match result {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!(error = %e, "Request processing error");
            ResponseContext::error(e.status_code(), &e.to_string())
        }
    };

    // Record metrics
    let duration = request_start.elapsed().as_secs_f64();
    let response_size = response.body.as_ref().map(|b| b.len()).unwrap_or(0);

    metrics.record_request(
        &method,
        &path,
        response.status_code,
        duration,
        request_size,
        response_size,
    );

    metrics.requests_in_flight.dec();

    // Convert ResponseContext to hyper response
    Ok(build_response(response))
}

/// Build hyper response from ResponseContext
fn build_response(ctx: ResponseContext) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(ctx.status_code);

    for (key, value) in ctx.headers {
        builder = builder.header(key, value);
    }

    let body = ctx.body.unwrap_or_else(Bytes::new);

    builder.body(Full::new(body)).unwrap_or_else(|_| {
        Response::builder()
            .status(500)
            .body(Full::new(Bytes::from("Internal Server Error")))
            .unwrap()
    })
}

/// Create an error response
fn error_response(status: u16, message: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": {
            "status": status,
            "message": message
        }
    });

    Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

/// Handle health endpoint
async fn handle_health(
    health_checker: &Arc<HealthChecker>,
    start_time: Instant,
) -> Response<Full<Bytes>> {
    let states = health_checker.get_health_states().await;
    let uptime = start_time.elapsed();

    let response = HealthResponse::from_states(&states, uptime, env!("CARGO_PKG_VERSION"));

    let status = if response.status == "healthy" { 200 } else { 503 };

    let body = serde_json::to_string_pretty(&response).unwrap_or_else(|_| "{}".to_string());

    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

/// Handle readiness endpoint
async fn handle_ready(health_checker: &Arc<HealthChecker>) -> Response<Full<Bytes>> {
    let mut ready = ReadyResponse::new();

    let is_healthy = health_checker.is_healthy().await;
    ready.add_check("backends", is_healthy);

    let status = if ready.ready { 200 } else { 503 };

    let body = serde_json::to_string_pretty(&ready).unwrap_or_else(|_| "{}".to_string());

    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

/// Handle metrics endpoint
fn handle_metrics(metrics: &SharedMetrics) -> Response<Full<Bytes>> {
    let output = metrics.export();

    Response::builder()
        .status(200)
        .header("Content-Type", "text/plain; version=0.0.4")
        .body(Full::new(Bytes::from(output)))
        .unwrap()
}
