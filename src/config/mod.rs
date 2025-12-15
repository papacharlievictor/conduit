mod settings;

pub use settings::*;

use crate::error::{ConduitError, Result};
use std::path::Path;

/// Load configuration from a file
pub fn load_config<P: AsRef<Path>>(path: P) -> Result<Settings> {
    let path = path.as_ref();
    let content = std::fs::read_to_string(path)
        .map_err(|e| ConduitError::Config(format!("Failed to read config file: {}", e)))?;

    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("yaml");

    match extension {
        "yaml" | "yml" => {
            serde_yaml::from_str(&content).map_err(|e| ConduitError::Config(e.to_string()))
        }
        "toml" => toml::from_str(&content).map_err(|e| ConduitError::Config(e.to_string())),
        "json" => {
            serde_json::from_str(&content).map_err(|e| ConduitError::Config(e.to_string()))
        }
        _ => Err(ConduitError::Config(format!(
            "Unsupported config format: {}",
            extension
        ))),
    }
}

/// Load configuration with environment variable overrides
pub fn load_config_with_env<P: AsRef<Path>>(path: P) -> Result<Settings> {
    let mut settings = load_config(path)?;

    // Override with environment variables
    if let Ok(port) = std::env::var("CONDUIT_PORT") {
        if let Ok(p) = port.parse() {
            settings.server.port = p;
        }
    }

    if let Ok(host) = std::env::var("CONDUIT_HOST") {
        settings.server.host = host;
    }

    if let Ok(level) = std::env::var("CONDUIT_LOG_LEVEL") {
        settings.logging.level = level;
    }

    Ok(settings)
}
