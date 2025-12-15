use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tokio::signal;
use tokio::sync::watch;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use conduit::{config, Server, VERSION};

#[derive(Parser)]
#[command(name = "conduit")]
#[command(author = "Conduit Contributors")]
#[command(version = VERSION)]
#[command(about = "A fast, resilient API gateway and middleware platform", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the proxy server
    Run {
        /// Configuration file path
        #[arg(short, long, default_value = "config.yaml")]
        config: PathBuf,

        /// Log level (trace, debug, info, warn, error)
        #[arg(short, long, default_value = "info")]
        log_level: String,
    },

    /// Validate configuration file
    Validate {
        /// Configuration file path
        #[arg(short, long, default_value = "config.yaml")]
        config: PathBuf,
    },

    /// Generate example configuration
    Init {
        /// Output file path
        #[arg(short, long, default_value = "config.yaml")]
        output: PathBuf,

        /// Configuration format (yaml, toml, json)
        #[arg(short, long, default_value = "yaml")]
        format: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run { config: config_path, log_level } => {
            run_server(config_path, log_level).await
        }
        Commands::Validate { config: config_path } => {
            validate_config(config_path)
        }
        Commands::Init { output, format } => {
            generate_config(output, format)
        }
    }
}

async fn run_server(config_path: PathBuf, log_level: String) -> anyhow::Result<()> {
    // Initialize logging
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&log_level));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();

    tracing::info!(
        version = VERSION,
        config = %config_path.display(),
        "Starting Conduit"
    );

    // Load configuration
    let settings = config::load_config_with_env(&config_path)?;

    tracing::info!(
        host = %settings.server.host,
        port = settings.server.port,
        backends = settings.proxy.targets.len(),
        "Configuration loaded"
    );

    // Create server
    let server = Server::new(settings)?;

    // Setup shutdown signal
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Handle shutdown signals
    tokio::spawn(async move {
        let ctrl_c = async {
            signal::ctrl_c()
                .await
                .expect("Failed to install Ctrl+C handler");
        };

        #[cfg(unix)]
        let terminate = async {
            signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("Failed to install signal handler")
                .recv()
                .await;
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {
                tracing::info!("Received Ctrl+C, initiating shutdown...");
            }
            _ = terminate => {
                tracing::info!("Received SIGTERM, initiating shutdown...");
            }
        }

        let _ = shutdown_tx.send(true);
    });

    // Run server
    server.run(shutdown_rx).await?;

    Ok(())
}

fn validate_config(config_path: PathBuf) -> anyhow::Result<()> {
    println!("Validating configuration: {}", config_path.display());

    match config::load_config(&config_path) {
        Ok(settings) => {
            println!("Configuration is valid!");
            println!();
            println!("Server:");
            println!("  Host: {}:{}", settings.server.host, settings.server.port);
            println!("  Workers: {}", settings.server.workers);
            println!();
            println!("Proxy:");
            println!("  Backends: {}", settings.proxy.targets.len());
            for target in &settings.proxy.targets {
                println!("    - {} -> {}", target.name, target.url);
            }
            println!("  Load balancing: {:?}", settings.proxy.load_balancing);
            println!("  Timeout: {:?}", settings.proxy.timeout);
            println!("  Retries: {}", settings.proxy.retries);
            println!();
            println!("Filters:");
            if settings.filters.rate_limit.is_some() {
                println!("  - Rate limiting: enabled");
            }
            if settings.filters.auth.is_some() {
                println!("  - Authentication: enabled");
            }
            if settings.filters.cors.is_some() {
                println!("  - CORS: enabled");
            }
            if settings.filters.compression.is_some() {
                println!("  - Compression: enabled");
            }

            Ok(())
        }
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            std::process::exit(1);
        }
    }
}

fn generate_config(output: PathBuf, format: String) -> anyhow::Result<()> {
    let example_config = r#"# Conduit Configuration
# A fast, resilient API gateway and middleware platform

server:
  host: "0.0.0.0"
  port: 8080
  workers: 4
  max_connections: 10000
  shutdown_timeout: "30s"

proxy:
  targets:
    - name: "api-backend-1"
      url: "http://localhost:3001"
      weight: 1
      health_check:
        path: "/health"
        interval: "10s"
        timeout: "5s"
        healthy_threshold: 2
        unhealthy_threshold: 3
    - name: "api-backend-2"
      url: "http://localhost:3002"
      weight: 1

  load_balancing: round_robin  # Options: round_robin, random, least_connections, weighted_round_robin, ip_hash
  timeout: "30s"
  connect_timeout: "5s"
  retries: 3

  circuit_breaker:
    enabled: true
    failure_threshold: 5
    reset_timeout: "30s"
    half_open_requests: 3

filters:
  # Rate limiting
  rate_limit:
    enabled: true
    requests_per_second: 100
    burst_size: 50
    key_extractor: ip_address  # Options: ip_address, api_key, user_id

  # Authentication
  auth:
    enabled: true
    skip_paths:
      - "/health"
      - "/metrics"
      - "/ready"
    api_keys:
      enabled: true
      header_name: "X-API-Key"
      keys:
        "your-api-key-here":
          name: "Production Key"
          allowed_routes: []
    jwt:
      secret: "your-jwt-secret-here"
      algorithm: "HS256"
      header_name: "Authorization"

  # CORS
  cors:
    enabled: true
    allowed_origins:
      - "*"
    allowed_methods:
      - "GET"
      - "POST"
      - "PUT"
      - "DELETE"
      - "OPTIONS"
    allowed_headers:
      - "Content-Type"
      - "Authorization"
      - "X-API-Key"
    max_age: 86400
    allow_credentials: false

  # Response compression
  compression:
    enabled: true
    level: 6
    min_size: 1024
    content_types:
      - "application/json"
      - "text/html"
      - "text/plain"

  # Request validation
  request_validation:
    enabled: true
    max_body_size: 10485760  # 10MB
    max_header_size: 8192
    max_uri_length: 2048
    blocked_user_agents:
      - "BadBot.*"
    required_headers: []

  # IP filtering
  ip_filter:
    enabled: false
    mode: blacklist  # Options: blacklist, whitelist
    blacklist:
      - "10.0.0.0/8"
    whitelist: []

  # Header manipulation
  header_filter:
    request_add:
      X-Proxy: "Conduit"
    request_remove:
      - "X-Forwarded-For"
    response_add:
      X-Powered-By: "Conduit"
    response_remove:
      - "Server"

  # URL rewriting
  url_rewrite:
    enabled: false
    rules:
      - pattern: "^/api/v1/(.*)"
        replacement: "/api/v2/$1"
        redirect: false

# Logging
logging:
  level: "info"
  format: "pretty"  # Options: pretty, json
  access_log:
    enabled: true
    path: "/var/log/conduit/access.log"
    format: "combined"

# Prometheus metrics
metrics:
  enabled: true
  path: "/metrics"
  port: 9090

# Health checks
health:
  enabled: true
  path: "/health"
  ready_path: "/ready"
"#;

    let content = match format.as_str() {
        "yaml" | "yml" => example_config.to_string(),
        "toml" => {
            // Convert to TOML format
            let settings: config::Settings = serde_yaml::from_str(example_config)?;
            toml::to_string_pretty(&settings)?
        }
        "json" => {
            // Convert to JSON format
            let settings: config::Settings = serde_yaml::from_str(example_config)?;
            serde_json::to_string_pretty(&settings)?
        }
        _ => {
            eprintln!("Unsupported format: {}. Use yaml, toml, or json.", format);
            std::process::exit(1);
        }
    };

    std::fs::write(&output, content)?;
    println!("Generated configuration file: {}", output.display());

    Ok(())
}
