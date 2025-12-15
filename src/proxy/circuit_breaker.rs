use dashmap::DashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config::CircuitBreakerConfig;

/// Circuit breaker states
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CircuitState {
    Closed,    // Normal operation
    Open,      // Failing, rejecting requests
    HalfOpen,  // Testing if backend recovered
}

/// Per-backend circuit breaker state
struct BackendCircuit {
    state: std::sync::atomic::AtomicU8,
    failure_count: AtomicU32,
    success_count: AtomicU32,
    last_failure_time: AtomicU64,
    half_open_requests: AtomicU32,
}

impl BackendCircuit {
    fn new() -> Self {
        Self {
            state: std::sync::atomic::AtomicU8::new(0), // 0 = Closed
            failure_count: AtomicU32::new(0),
            success_count: AtomicU32::new(0),
            last_failure_time: AtomicU64::new(0),
            half_open_requests: AtomicU32::new(0),
        }
    }

    fn get_state(&self) -> CircuitState {
        match self.state.load(Ordering::SeqCst) {
            0 => CircuitState::Closed,
            1 => CircuitState::Open,
            2 => CircuitState::HalfOpen,
            _ => CircuitState::Closed,
        }
    }

    fn set_state(&self, state: CircuitState) {
        let value = match state {
            CircuitState::Closed => 0,
            CircuitState::Open => 1,
            CircuitState::HalfOpen => 2,
        };
        self.state.store(value, Ordering::SeqCst);
    }
}

/// Circuit breaker for protecting against failing backends
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    circuits: DashMap<String, BackendCircuit>,
    start_time: Instant,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            circuits: DashMap::new(),
            start_time: Instant::now(),
        }
    }

    /// Check if request should be allowed through
    pub fn allow_request(&self, backend_name: &str) -> bool {
        if !self.config.enabled {
            return true;
        }

        let circuit = self
            .circuits
            .entry(backend_name.to_string())
            .or_insert_with(BackendCircuit::new);

        match circuit.get_state() {
            CircuitState::Closed => true,
            CircuitState::Open => {
                // Check if reset timeout has passed
                let last_failure = circuit.last_failure_time.load(Ordering::SeqCst);
                let now = self.start_time.elapsed().as_millis() as u64;

                if now - last_failure > self.config.reset_timeout.as_millis() as u64 {
                    // Transition to half-open
                    circuit.set_state(CircuitState::HalfOpen);
                    circuit.half_open_requests.store(0, Ordering::SeqCst);
                    tracing::info!(
                        backend = backend_name,
                        "Circuit breaker transitioning to half-open"
                    );
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                // Allow limited requests through
                let requests = circuit.half_open_requests.fetch_add(1, Ordering::SeqCst);
                requests < self.config.half_open_requests
            }
        }
    }

    /// Record a successful request
    pub fn record_success(&self, backend_name: &str) {
        if !self.config.enabled {
            return;
        }

        let circuit = self
            .circuits
            .entry(backend_name.to_string())
            .or_insert_with(BackendCircuit::new);

        match circuit.get_state() {
            CircuitState::HalfOpen => {
                let successes = circuit.success_count.fetch_add(1, Ordering::SeqCst) + 1;

                // If enough successes in half-open, transition to closed
                if successes >= self.config.half_open_requests {
                    circuit.set_state(CircuitState::Closed);
                    circuit.failure_count.store(0, Ordering::SeqCst);
                    circuit.success_count.store(0, Ordering::SeqCst);
                    tracing::info!(backend = backend_name, "Circuit breaker closed");
                }
            }
            CircuitState::Closed => {
                // Reset failure count on success
                circuit.failure_count.store(0, Ordering::SeqCst);
            }
            CircuitState::Open => {
                // Shouldn't happen, but reset anyway
                circuit.failure_count.store(0, Ordering::SeqCst);
            }
        }
    }

    /// Record a failed request
    pub fn record_failure(&self, backend_name: &str) {
        if !self.config.enabled {
            return;
        }

        let circuit = self
            .circuits
            .entry(backend_name.to_string())
            .or_insert_with(BackendCircuit::new);

        let now = self.start_time.elapsed().as_millis() as u64;
        circuit.last_failure_time.store(now, Ordering::SeqCst);

        match circuit.get_state() {
            CircuitState::Closed => {
                let failures = circuit.failure_count.fetch_add(1, Ordering::SeqCst) + 1;

                if failures >= self.config.failure_threshold {
                    circuit.set_state(CircuitState::Open);
                    tracing::warn!(
                        backend = backend_name,
                        failures = failures,
                        "Circuit breaker opened"
                    );
                }
            }
            CircuitState::HalfOpen => {
                // Any failure in half-open goes back to open
                circuit.set_state(CircuitState::Open);
                circuit.success_count.store(0, Ordering::SeqCst);
                tracing::warn!(backend = backend_name, "Circuit breaker re-opened from half-open");
            }
            CircuitState::Open => {
                // Already open, just update last failure time
            }
        }
    }

    /// Get the current state of a backend's circuit breaker
    pub fn get_state(&self, backend_name: &str) -> CircuitState {
        self.circuits
            .get(backend_name)
            .map(|c| c.get_state())
            .unwrap_or(CircuitState::Closed)
    }

    /// Get all circuit states for monitoring
    pub fn get_all_states(&self) -> Vec<(String, CircuitState)> {
        self.circuits
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().get_state()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_config() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 3,
            reset_timeout: Duration::from_millis(100),
            half_open_requests: 2,
        }
    }

    #[test]
    fn test_circuit_stays_closed_on_success() {
        let cb = CircuitBreaker::new(create_test_config());

        cb.record_success("backend1");
        cb.record_success("backend1");

        assert!(cb.allow_request("backend1"));
        assert_eq!(cb.get_state("backend1"), CircuitState::Closed);
    }

    #[test]
    fn test_circuit_opens_after_failures() {
        let cb = CircuitBreaker::new(create_test_config());

        cb.record_failure("backend1");
        cb.record_failure("backend1");
        assert!(cb.allow_request("backend1"));

        cb.record_failure("backend1");
        assert_eq!(cb.get_state("backend1"), CircuitState::Open);
        assert!(!cb.allow_request("backend1"));
    }

    #[test]
    fn test_circuit_transitions_to_half_open() {
        let mut config = create_test_config();
        config.reset_timeout = Duration::from_millis(10);

        let cb = CircuitBreaker::new(config);

        // Open the circuit
        cb.record_failure("backend1");
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        assert_eq!(cb.get_state("backend1"), CircuitState::Open);

        // Wait for reset timeout
        std::thread::sleep(Duration::from_millis(20));

        // Should transition to half-open
        assert!(cb.allow_request("backend1"));
        assert_eq!(cb.get_state("backend1"), CircuitState::HalfOpen);
    }

    #[test]
    fn test_circuit_closes_after_half_open_successes() {
        let mut config = create_test_config();
        config.reset_timeout = Duration::from_millis(10);
        config.half_open_requests = 2;

        let cb = CircuitBreaker::new(config);

        // Open the circuit
        cb.record_failure("backend1");
        cb.record_failure("backend1");
        cb.record_failure("backend1");

        // Wait and transition to half-open
        std::thread::sleep(Duration::from_millis(20));
        cb.allow_request("backend1");

        // Record successes to close
        cb.record_success("backend1");
        cb.record_success("backend1");

        assert_eq!(cb.get_state("backend1"), CircuitState::Closed);
    }
}
