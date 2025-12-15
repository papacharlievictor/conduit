//! TLS/HTTPS support using rustls

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use rustls_pemfile::{certs, private_key};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

use crate::config::TlsConfig;
use crate::error::{ConduitError, Result};

/// Load TLS configuration and create acceptor
pub fn create_tls_acceptor(config: &TlsConfig) -> Result<TlsAcceptor> {
    let server_config = create_server_config(config)?;
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Create rustls ServerConfig from TLS configuration
fn create_server_config(config: &TlsConfig) -> Result<ServerConfig> {
    // Load certificate chain
    let certs = load_certs(&config.cert_path)?;

    // Load private key
    let key = load_private_key(&config.key_path)?;

    // Build server config
    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ConduitError::Config(format!("TLS configuration error: {}", e)))?;

    // Enable HTTP/2 via ALPN
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(server_config)
}

/// Load certificates from PEM file
fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let cert_file = File::open(Path::new(path))
        .map_err(|e| ConduitError::Config(format!("Failed to open cert file '{}': {}", path, e)))?;

    let mut reader = BufReader::new(cert_file);

    let certs: Vec<CertificateDer<'static>> = certs(&mut reader)
        .filter_map(|cert| cert.ok())
        .collect();

    if certs.is_empty() {
        return Err(ConduitError::Config(format!(
            "No certificates found in '{}'",
            path
        )));
    }

    tracing::info!(cert_count = certs.len(), path = %path, "Loaded TLS certificates");
    Ok(certs)
}

/// Load private key from PEM file
fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let key_file = File::open(Path::new(path))
        .map_err(|e| ConduitError::Config(format!("Failed to open key file '{}': {}", path, e)))?;

    let mut reader = BufReader::new(key_file);

    let key = private_key(&mut reader)
        .map_err(|e| ConduitError::Config(format!("Failed to parse private key: {}", e)))?
        .ok_or_else(|| ConduitError::Config(format!("No private key found in '{}'", path)))?;

    tracing::info!(path = %path, "Loaded TLS private key");
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    // Generate a self-signed cert for testing
    fn generate_test_cert() -> (String, String) {
        // This would require rcgen in real tests
        // For now, we'll just test the error paths
        ("".to_string(), "".to_string())
    }

    #[test]
    fn test_missing_cert_file() {
        let config = TlsConfig {
            cert_path: "/nonexistent/cert.pem".to_string(),
            key_path: "/nonexistent/key.pem".to_string(),
            client_auth: None,
        };

        let result = create_tls_acceptor(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_cert_file() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        File::create(&cert_path).unwrap();
        File::create(&key_path).unwrap();

        let config = TlsConfig {
            cert_path: cert_path.to_str().unwrap().to_string(),
            key_path: key_path.to_str().unwrap().to_string(),
            client_auth: None,
        };

        let result = create_tls_acceptor(&config);
        assert!(result.is_err());
    }
}
