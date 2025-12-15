//! Hot configuration reload with file watching

use arc_swap::ArcSwap;
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::config::{load_config, Settings};
use crate::error::{ConduitError, Result};

/// Shared configuration that can be hot-reloaded
pub type SharedConfig = Arc<ArcSwap<Settings>>;

/// Configuration reloader that watches for file changes
pub struct ConfigReloader {
    config_path: PathBuf,
    shared_config: SharedConfig,
    _watcher: RecommendedWatcher,
}

impl ConfigReloader {
    /// Create a new config reloader and start watching
    pub fn new<P: AsRef<Path>>(config_path: P, initial_config: Settings) -> Result<Self> {
        let config_path = config_path.as_ref().to_path_buf();
        let shared_config = Arc::new(ArcSwap::from_pointee(initial_config));

        // Create async channel for file events
        let (tx, mut rx) = mpsc::channel::<std::result::Result<Event, notify::Error>>(100);

        // Create file watcher
        let watcher_tx = tx.clone();
        let mut watcher = RecommendedWatcher::new(
            move |res| {
                let _ = watcher_tx.blocking_send(res);
            },
            Config::default().with_poll_interval(Duration::from_secs(2)),
        )
        .map_err(|e| ConduitError::Config(format!("Failed to create file watcher: {}", e)))?;

        // Watch the config file's parent directory
        let watch_path = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        watcher
            .watch(&watch_path, RecursiveMode::NonRecursive)
            .map_err(|e| ConduitError::Config(format!("Failed to watch config path: {}", e)))?;

        let shared_config_clone = shared_config.clone();
        let config_path_clone = config_path.clone();

        // Spawn task to handle file events
        tokio::spawn(async move {
            while let Some(event_result) = rx.recv().await {
                match event_result {
                    Ok(event) => {
                        // Check if the event is for our config file
                        let is_config_event = event.paths.iter().any(|p| {
                            p.file_name() == config_path_clone.file_name()
                        });

                        if is_config_event && event.kind.is_modify() {
                            tracing::info!("Config file change detected, reloading...");

                            // Small delay to ensure file write is complete
                            tokio::time::sleep(Duration::from_millis(100)).await;

                            match load_config(&config_path_clone) {
                                Ok(new_config) => {
                                    shared_config_clone.store(Arc::new(new_config));
                                    tracing::info!("Configuration reloaded successfully");
                                }
                                Err(e) => {
                                    tracing::error!(error = %e, "Failed to reload config, keeping current config");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "File watcher error");
                    }
                }
            }
        });

        tracing::info!(path = %config_path.display(), "Config hot reload enabled");

        Ok(Self {
            config_path,
            shared_config,
            _watcher: watcher,
        })
    }

    /// Get shared config reference
    pub fn config(&self) -> SharedConfig {
        self.shared_config.clone()
    }

    /// Get current config snapshot
    pub fn current_config(&self) -> Arc<Settings> {
        self.shared_config.load_full()
    }

    /// Manually trigger reload
    pub fn reload(&self) -> Result<()> {
        let new_config = load_config(&self.config_path)?;
        self.shared_config.store(Arc::new(new_config));
        tracing::info!("Configuration manually reloaded");
        Ok(())
    }
}

/// Create a shared config without hot reload
pub fn create_shared_config(config: Settings) -> SharedConfig {
    Arc::new(ArcSwap::from_pointee(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use tempfile::tempdir;

    fn create_test_config_content(port: u16) -> String {
        format!(
            r#"
server:
  host: "127.0.0.1"
  port: {}

proxy:
  targets:
    - name: "backend"
      url: "http://localhost:3000"

logging:
  level: "info"

metrics:
  enabled: true

health:
  enabled: true
"#,
            port
        )
    }

    #[test]
    fn test_create_shared_config() {
        let config = Settings::default();
        let shared = create_shared_config(config);
        let loaded = shared.load();
        assert_eq!(loaded.server.host, "0.0.0.0");
    }

    #[tokio::test]
    async fn test_config_reloader_creation() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.yaml");

        let content = create_test_config_content(8080);
        fs::write(&config_path, &content).unwrap();

        let initial_config = load_config(&config_path).unwrap();
        let reloader = ConfigReloader::new(&config_path, initial_config);

        assert!(reloader.is_ok());
    }

    #[tokio::test]
    async fn test_manual_reload() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.yaml");

        let content = create_test_config_content(8080);
        fs::write(&config_path, &content).unwrap();

        let initial_config = load_config(&config_path).unwrap();
        let reloader = ConfigReloader::new(&config_path, initial_config).unwrap();

        assert_eq!(reloader.current_config().server.port, 8080);

        // Update config file
        let new_content = create_test_config_content(9090);
        fs::write(&config_path, &new_content).unwrap();

        // Manual reload
        reloader.reload().unwrap();

        assert_eq!(reloader.current_config().server.port, 9090);
    }
}
