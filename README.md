# Conduit

A fast, resilient API middleware platform written in Rust.

Conduit is a high-performance reverse proxy and API gateway designed to handle common API processing tasks such as authentication, rate limiting, request validation, and more.

## Features

- **High Performance**: Built with Rust and Tokio for maximum throughput and minimal latency
- **TLS/HTTPS**: Full TLS 1.2/1.3 support with rustls
- **HTTP/2**: HTTP/2 support with automatic protocol negotiation
- **Rate Limiting**: Token bucket algorithm with configurable limits per IP, API key, or custom keys
- **Distributed Rate Limiting**: Redis-backed sliding window for multi-instance deployments
- **Authentication**: API key, JWT, and Basic authentication support
- **Load Balancing**: Multiple strategies including round-robin, weighted, least connections, random, and IP hash
- **Circuit Breaker**: Automatic failure detection and recovery for upstream services
- **CORS Support**: Full Cross-Origin Resource Sharing configuration
- **Compression**: Gzip and deflate response compression
- **URL Rewriting**: Regex-based URL rewriting and redirects
- **Request Validation**: Size limits, blocked user agents, required headers
- **IP Filtering**: Whitelist and blacklist with CIDR notation support
- **Header Manipulation**: Add, remove, or modify request/response headers
- **Prometheus Metrics**: Built-in metrics endpoint for monitoring
- **OpenTelemetry Tracing**: Distributed tracing with OTLP export
- **Health Checks**: Active health checking for upstream backends
- **Hot Reload**: Configuration changes without restart
- **Graceful Shutdown**: Clean shutdown with connection draining

## Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/papacharlievictor/conduit.git
cd conduit

# Build release binary
cargo build --release

# The binary will be at ./target/release/conduit
```

### Running

```bash
# Generate example configuration
./target/release/conduit init -o config.yaml

# Validate configuration
./target/release/conduit validate -c config.yaml

# Start the server
./target/release/conduit run -c config.yaml
```

### Docker

```dockerfile
FROM rust:1.75 as builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/conduit /usr/local/bin/
COPY config.yaml /etc/conduit/
EXPOSE 8080
CMD ["conduit", "run", "-c", "/etc/conduit/config.yaml"]
```

## Configuration

Conduit supports YAML, TOML, and JSON configuration formats. Environment variables can override configuration values:

- `CONDUIT_PORT` - Server port
- `CONDUIT_HOST` - Server host
- `CONDUIT_LOG_LEVEL` - Log level

### Example Configuration

```yaml
server:
  host: "0.0.0.0"
  port: 8080
  workers: 4
  http2: true

proxy:
  targets:
    - name: "api-backend"
      url: "http://localhost:3000"
      weight: 1
      health_check:
        path: "/health"
        interval: "10s"
  load_balancing: round_robin
  timeout: "30s"
  retries: 3

filters:
  rate_limit:
    enabled: true
    requests_per_second: 100
    burst_size: 50

  auth:
    enabled: true
    api_keys:
      enabled: true
      keys:
        "your-api-key":
          name: "Production Key"

  cors:
    enabled: true
    allowed_origins: ["*"]
```

## Architecture

```
                    ┌─────────────────────────────────────────┐
                    │                Conduit                   │
                    │                                          │
   Request ──────►  │  ┌─────────────────────────────────┐    │
                    │  │        Filter Chain              │    │
                    │  │  ┌─────┐ ┌─────┐ ┌─────┐       │    │
                    │  │  │ IP  │→│Rate │→│Auth │→ ...   │    │
                    │  │  │Filter│ │Limit│ │    │        │    │
                    │  │  └─────┘ └─────┘ └─────┘       │    │
                    │  └─────────────┬───────────────────┘    │
                    │                │                         │
                    │                ▼                         │
                    │  ┌─────────────────────────────────┐    │
                    │  │         Proxy Engine             │    │
                    │  │  ┌───────────┐ ┌─────────────┐  │    │
                    │  │  │   Load    │ │   Circuit   │  │    │
                    │  │  │ Balancer  │ │   Breaker   │  │    │
                    │  │  └───────────┘ └─────────────┘  │    │
                    │  └─────────────┬───────────────────┘    │
                    │                │                         │
                    └────────────────┼─────────────────────────┘
                                     │
                                     ▼
                    ┌────────┐   ┌────────┐   ┌────────┐
                    │Backend │   │Backend │   │Backend │
                    │   1    │   │   2    │   │   3    │
                    └────────┘   └────────┘   └────────┘
```

## Filter Chain

Filters are executed in a specific order:

1. **IP Filter** - Block/allow IPs early
2. **Request Validation** - Validate request size and format
3. **CORS** - Handle preflight requests
4. **Rate Limiting** - Enforce rate limits
5. **Authentication** - Verify credentials
6. **URL Rewrite** - Transform URLs
7. **Header Filter** - Modify headers
8. **Compression** - Compress responses
9. **Logging** - Log request details

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `/health` | Health check endpoint (configurable) |
| `/ready` | Readiness check endpoint |
| `/metrics` | Prometheus metrics endpoint |

## Metrics

Conduit exposes Prometheus-compatible metrics:

- `conduit_requests_total` - Total requests by method, path, status
- `conduit_request_duration_seconds` - Request latency histogram
- `conduit_requests_in_flight` - Current in-flight requests
- `conduit_backend_requests_total` - Backend requests
- `conduit_circuit_breaker_state` - Circuit breaker states
- `conduit_rate_limit_hits_total` - Rate limit hits
- `conduit_active_connections` - Active connections

## Benchmarks

Run benchmarks with:

```bash
cargo bench
```

## Development

```bash
# Run tests
cargo test

# Run with debug logging
RUST_LOG=debug cargo run -- run -c config.yaml

# Check formatting
cargo fmt --check

# Run clippy
cargo clippy
```

## Performance Tuning

For production deployments:

1. Use release builds: `cargo build --release`
2. Tune `max_connections` based on expected load
3. Adjust `workers` to match CPU cores
4. Configure appropriate timeouts
5. Enable circuit breaker for resilience
6. Use connection pooling (built-in)

## Contributing

Contributions are welcome! Please read the contributing guidelines before submitting a PR.

## Acknowledgments

Built with [Tokio](https://tokio.rs/), [Hyper](https://hyper.rs/), and [Tower](https://github.com/tower-rs/tower)
