use dashmap::DashMap;
use rand::Rng;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::config::{LoadBalancingStrategy, TargetConfig};

/// Backend target state
#[derive(Debug, Clone)]
pub struct Backend {
    pub name: String,
    pub url: String,
    pub weight: u32,
    pub healthy: bool,
}

impl Backend {
    pub fn from_config(config: &TargetConfig) -> Self {
        Self {
            name: config.name.clone(),
            url: config.url.clone(),
            weight: config.weight,
            healthy: true,
        }
    }
}

/// Load balancer for distributing requests across backends
pub struct LoadBalancer {
    strategy: LoadBalancingStrategy,
    backends: Vec<Arc<Backend>>,
    round_robin_counter: AtomicUsize,
    connection_counts: DashMap<String, AtomicUsize>,
}

impl LoadBalancer {
    pub fn new(strategy: LoadBalancingStrategy, targets: &[TargetConfig]) -> Self {
        let backends = targets
            .iter()
            .map(|t| Arc::new(Backend::from_config(t)))
            .collect();

        Self {
            strategy,
            backends,
            round_robin_counter: AtomicUsize::new(0),
            connection_counts: DashMap::new(),
        }
    }

    /// Select a backend based on the load balancing strategy
    pub fn select(&self, client_ip: Option<&str>) -> Option<Arc<Backend>> {
        let healthy_backends: Vec<_> = self.backends.iter().filter(|b| b.healthy).collect();

        if healthy_backends.is_empty() {
            // Fallback to all backends if none are healthy
            if self.backends.is_empty() {
                return None;
            }
            return self.select_from(&self.backends.iter().collect::<Vec<_>>(), client_ip);
        }

        self.select_from(&healthy_backends, client_ip)
    }

    fn select_from(
        &self,
        backends: &[&Arc<Backend>],
        client_ip: Option<&str>,
    ) -> Option<Arc<Backend>> {
        if backends.is_empty() {
            return None;
        }

        match self.strategy {
            LoadBalancingStrategy::RoundRobin => self.round_robin(backends),
            LoadBalancingStrategy::Random => self.random(backends),
            LoadBalancingStrategy::LeastConnections => self.least_connections(backends),
            LoadBalancingStrategy::WeightedRoundRobin => self.weighted_round_robin(backends),
            LoadBalancingStrategy::IpHash => self.ip_hash(backends, client_ip),
        }
    }

    fn round_robin(&self, backends: &[&Arc<Backend>]) -> Option<Arc<Backend>> {
        let index = self.round_robin_counter.fetch_add(1, Ordering::Relaxed) % backends.len();
        Some(backends[index].clone())
    }

    fn random(&self, backends: &[&Arc<Backend>]) -> Option<Arc<Backend>> {
        let mut rng = rand::thread_rng();
        let index = rng.gen_range(0..backends.len());
        Some(backends[index].clone())
    }

    fn least_connections(&self, backends: &[&Arc<Backend>]) -> Option<Arc<Backend>> {
        backends
            .iter()
            .min_by_key(|b| {
                self.connection_counts
                    .get(&b.name)
                    .map(|c| c.load(Ordering::Relaxed))
                    .unwrap_or(0)
            })
            .map(|b| (*b).clone())
    }

    fn weighted_round_robin(&self, backends: &[&Arc<Backend>]) -> Option<Arc<Backend>> {
        let total_weight: u32 = backends.iter().map(|b| b.weight).sum();
        if total_weight == 0 {
            return self.round_robin(backends);
        }

        let counter = self.round_robin_counter.fetch_add(1, Ordering::Relaxed);
        let mut target = (counter as u32) % total_weight;

        for backend in backends {
            if target < backend.weight {
                return Some((*backend).clone());
            }
            target -= backend.weight;
        }

        Some(backends[0].clone())
    }

    fn ip_hash(&self, backends: &[&Arc<Backend>], client_ip: Option<&str>) -> Option<Arc<Backend>> {
        let ip = client_ip.unwrap_or("0.0.0.0");
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        ip.hash(&mut hasher);
        let hash = hasher.finish() as usize;
        let index = hash % backends.len();
        Some(backends[index].clone())
    }

    /// Increment connection count for a backend
    pub fn increment_connections(&self, backend_name: &str) {
        self.connection_counts
            .entry(backend_name.to_string())
            .or_insert_with(|| AtomicUsize::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement connection count for a backend
    pub fn decrement_connections(&self, backend_name: &str) {
        if let Some(count) = self.connection_counts.get(backend_name) {
            count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Mark a backend as healthy/unhealthy
    pub fn set_backend_health(&mut self, backend_name: &str, healthy: bool) {
        for backend in &mut self.backends {
            if backend.name == backend_name {
                // Need to create new Arc since we can't mutate through Arc
                let mut new_backend = (**backend).clone();
                new_backend.healthy = healthy;
                *backend = Arc::new(new_backend);
                break;
            }
        }
    }

    /// Get all backends
    pub fn backends(&self) -> &[Arc<Backend>] {
        &self.backends
    }

    /// Get healthy backends count
    pub fn healthy_count(&self) -> usize {
        self.backends.iter().filter(|b| b.healthy).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_targets() -> Vec<TargetConfig> {
        vec![
            TargetConfig {
                name: "backend1".to_string(),
                url: "http://localhost:8001".to_string(),
                weight: 1,
                health_check: None,
                headers: std::collections::HashMap::new(),
            },
            TargetConfig {
                name: "backend2".to_string(),
                url: "http://localhost:8002".to_string(),
                weight: 2,
                health_check: None,
                headers: std::collections::HashMap::new(),
            },
        ]
    }

    #[test]
    fn test_round_robin() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::RoundRobin, &create_test_targets());

        let b1 = lb.select(None).unwrap();
        let b2 = lb.select(None).unwrap();
        let b3 = lb.select(None).unwrap();

        assert_eq!(b1.name, "backend1");
        assert_eq!(b2.name, "backend2");
        assert_eq!(b3.name, "backend1");
    }

    #[test]
    fn test_ip_hash_consistent() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::IpHash, &create_test_targets());

        let b1 = lb.select(Some("192.168.1.1")).unwrap();
        let b2 = lb.select(Some("192.168.1.1")).unwrap();

        assert_eq!(b1.name, b2.name);
    }

    #[test]
    fn test_weighted_round_robin() {
        let lb = LoadBalancer::new(LoadBalancingStrategy::WeightedRoundRobin, &create_test_targets());

        // With weights 1 and 2, backend2 should be selected twice as often
        let mut backend1_count = 0;
        let mut backend2_count = 0;

        for _ in 0..30 {
            let b = lb.select(None).unwrap();
            if b.name == "backend1" {
                backend1_count += 1;
            } else {
                backend2_count += 1;
            }
        }

        // backend2 should have roughly 2x the selections
        assert!(backend2_count > backend1_count);
    }
}
