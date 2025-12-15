use reqwest::Client;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::interval;

use crate::config::HealthCheckConfig;
use crate::proxy::LoadBalancer;

/// Health status for a backend
#[derive(Debug, Clone)]
pub struct BackendHealth {
    pub name: String,
    pub url: String,
    pub healthy: bool,
    pub last_check: Option<std::time::Instant>,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
}

/// Health checker for upstream backends
pub struct HealthChecker {
    client: Client,
    backends: HashMap<String, (String, HealthCheckConfig)>,
    health_states: Arc<RwLock<HashMap<String, BackendHealth>>>,
    load_balancer: Option<Arc<RwLock<LoadBalancer>>>,
}

impl HealthChecker {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("Failed to create health check client");

        Self {
            client,
            backends: HashMap::new(),
            health_states: Arc::new(RwLock::new(HashMap::new())),
            load_balancer: None,
        }
    }

    /// Add a backend to health check
    pub fn add_backend(&mut self, name: String, url: String, config: HealthCheckConfig) {
        self.backends.insert(name.clone(), (url.clone(), config));

        // Initialize health state
        let health = BackendHealth {
            name: name.clone(),
            url,
            healthy: true, // Assume healthy initially
            last_check: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
            last_error: None,
        };

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                self.health_states.write().await.insert(name, health);
            });
        });
    }

    /// Set the load balancer to update on health changes
    pub fn set_load_balancer(&mut self, lb: Arc<RwLock<LoadBalancer>>) {
        self.load_balancer = Some(lb);
    }

    /// Start the health check loop
    pub async fn start(self: Arc<Self>) {
        // Group backends by their check interval
        let mut interval_groups: HashMap<Duration, Vec<String>> = HashMap::new();

        for (name, (_, config)) in &self.backends {
            interval_groups
                .entry(config.interval)
                .or_default()
                .push(name.clone());
        }

        // Start a task for each interval group
        for (check_interval, backend_names) in interval_groups {
            let checker = self.clone();
            let names = backend_names.clone();

            tokio::spawn(async move {
                let mut ticker = interval(check_interval);

                loop {
                    ticker.tick().await;

                    for name in &names {
                        if let Err(e) = checker.check_backend(name).await {
                            tracing::error!(
                                backend = %name,
                                error = %e,
                                "Health check error"
                            );
                        }
                    }
                }
            });
        }
    }

    /// Check health of a specific backend
    async fn check_backend(&self, name: &str) -> Result<(), String> {
        let (url, config) = self
            .backends
            .get(name)
            .ok_or_else(|| format!("Backend {} not found", name))?;

        let check_url = format!("{}{}", url.trim_end_matches('/'), config.path);

        let result = tokio::time::timeout(config.timeout, self.client.get(&check_url).send()).await;

        let mut states = self.health_states.write().await;
        let state = states.get_mut(name).ok_or_else(|| "State not found")?;

        state.last_check = Some(std::time::Instant::now());

        match result {
            Ok(Ok(response)) if response.status().is_success() => {
                state.consecutive_successes += 1;
                state.consecutive_failures = 0;
                state.last_error = None;

                if !state.healthy && state.consecutive_successes >= config.healthy_threshold {
                    state.healthy = true;
                    tracing::info!(backend = %name, "Backend marked healthy");

                    // Update load balancer
                    if let Some(ref lb) = self.load_balancer {
                        lb.write().await.set_backend_health(name, true);
                    }
                }
            }
            Ok(Ok(response)) => {
                let error = format!("Health check returned status: {}", response.status());
                self.record_failure(state, &error, &config).await;
            }
            Ok(Err(e)) => {
                let error = format!("Health check request failed: {}", e);
                self.record_failure(state, &error, &config).await;
            }
            Err(_) => {
                let error = "Health check timed out".to_string();
                self.record_failure(state, &error, &config).await;
            }
        }

        Ok(())
    }

    async fn record_failure(
        &self,
        state: &mut BackendHealth,
        error: &str,
        config: &HealthCheckConfig,
    ) {
        state.consecutive_failures += 1;
        state.consecutive_successes = 0;
        state.last_error = Some(error.to_string());

        if state.healthy && state.consecutive_failures >= config.unhealthy_threshold {
            state.healthy = false;
            tracing::warn!(
                backend = %state.name,
                error = %error,
                "Backend marked unhealthy"
            );

            // Update load balancer
            if let Some(ref lb) = self.load_balancer {
                lb.write().await.set_backend_health(&state.name, false);
            }
        }
    }

    /// Get current health states
    pub async fn get_health_states(&self) -> HashMap<String, BackendHealth> {
        self.health_states.read().await.clone()
    }

    /// Get overall health status
    pub async fn is_healthy(&self) -> bool {
        let states = self.health_states.read().await;
        states.values().any(|s| s.healthy)
    }
}

impl Default for HealthChecker {
    fn default() -> Self {
        Self::new()
    }
}

/// Health check response
#[derive(Debug, serde::Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub uptime_seconds: u64,
    pub backends: Vec<BackendHealthResponse>,
}

#[derive(Debug, serde::Serialize)]
pub struct BackendHealthResponse {
    pub name: String,
    pub healthy: bool,
    pub last_check_seconds_ago: Option<u64>,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
}

impl HealthResponse {
    pub fn from_states(
        states: &HashMap<String, BackendHealth>,
        uptime: Duration,
        version: &str,
    ) -> Self {
        let all_healthy = states.values().filter(|s| !s.healthy).count() == 0;

        let backends = states
            .values()
            .map(|s| BackendHealthResponse {
                name: s.name.clone(),
                healthy: s.healthy,
                last_check_seconds_ago: s.last_check.map(|t| t.elapsed().as_secs()),
                consecutive_successes: s.consecutive_successes,
                consecutive_failures: s.consecutive_failures,
            })
            .collect();

        Self {
            status: if all_healthy { "healthy" } else { "degraded" }.to_string(),
            version: version.to_string(),
            uptime_seconds: uptime.as_secs(),
            backends,
        }
    }
}

/// Readiness check response
#[derive(Debug, serde::Serialize)]
pub struct ReadyResponse {
    pub ready: bool,
    pub checks: HashMap<String, bool>,
}

impl ReadyResponse {
    pub fn new() -> Self {
        Self {
            ready: true,
            checks: HashMap::new(),
        }
    }

    pub fn add_check(&mut self, name: &str, passed: bool) {
        self.checks.insert(name.to_string(), passed);
        if !passed {
            self.ready = false;
        }
    }
}

impl Default for ReadyResponse {
    fn default() -> Self {
        Self::new()
    }
}
