use async_trait::async_trait;
use bytes::Bytes;
use flate2::write::{GzEncoder, DeflateEncoder};
use flate2::Compression;
use std::io::Write;

use super::{Filter, FilterAction, RequestContext, ResponseContext};
use crate::config::CompressionConfig;
use crate::error::Result;

/// Compression filter for response bodies
pub struct CompressionFilter {
    config: CompressionConfig,
}

impl CompressionFilter {
    pub fn new(config: CompressionConfig) -> Self {
        Self { config }
    }

    /// Check if the content type should be compressed
    fn should_compress_content_type(&self, content_type: &str) -> bool {
        self.config.content_types.iter().any(|ct| {
            content_type.starts_with(ct) || content_type.contains(ct)
        })
    }

    /// Get preferred encoding from Accept-Encoding header
    fn get_preferred_encoding(&self, accept_encoding: &str) -> Option<&'static str> {
        // Parse Accept-Encoding and pick the best supported encoding
        let encodings: Vec<(&str, f32)> = accept_encoding
            .split(',')
            .filter_map(|part| {
                let mut parts = part.trim().split(';');
                let encoding = parts.next()?.trim();
                let quality = parts
                    .next()
                    .and_then(|q| {
                        q.trim()
                            .strip_prefix("q=")
                            .and_then(|v| v.parse().ok())
                    })
                    .unwrap_or(1.0);
                Some((encoding, quality))
            })
            .collect();

        // Prefer gzip, then deflate
        let mut best_encoding = None;
        let mut best_quality = 0.0_f32;

        for (encoding, quality) in encodings {
            if quality > best_quality {
                match encoding {
                    "gzip" | "deflate" => {
                        best_encoding = Some(encoding);
                        best_quality = quality;
                    }
                    _ => {}
                }
            }
        }

        best_encoding.map(|e| match e {
            "gzip" => "gzip",
            "deflate" => "deflate",
            _ => "gzip",
        })
    }

    /// Compress data using gzip
    fn compress_gzip(&self, data: &[u8]) -> Result<Vec<u8>> {
        let level = Compression::new(self.config.level);
        let mut encoder = GzEncoder::new(Vec::new(), level);
        encoder.write_all(data).map_err(|e| {
            crate::error::ConduitError::Internal(format!("Gzip compression failed: {}", e))
        })?;
        encoder.finish().map_err(|e| {
            crate::error::ConduitError::Internal(format!("Gzip compression failed: {}", e))
        })
    }

    /// Compress data using deflate
    fn compress_deflate(&self, data: &[u8]) -> Result<Vec<u8>> {
        let level = Compression::new(self.config.level);
        let mut encoder = DeflateEncoder::new(Vec::new(), level);
        encoder.write_all(data).map_err(|e| {
            crate::error::ConduitError::Internal(format!("Deflate compression failed: {}", e))
        })?;
        encoder.finish().map_err(|e| {
            crate::error::ConduitError::Internal(format!("Deflate compression failed: {}", e))
        })
    }
}

#[async_trait]
impl Filter for CompressionFilter {
    fn name(&self) -> &'static str {
        "compression"
    }

    async fn on_request(&self, ctx: RequestContext) -> Result<FilterAction> {
        // Just pass through - compression happens on response
        Ok(FilterAction::Continue(ctx))
    }

    async fn on_response(
        &self,
        request: &RequestContext,
        mut response: ResponseContext,
    ) -> Result<ResponseContext> {
        // Check if client accepts compression
        let accept_encoding = match request.get_header("Accept-Encoding") {
            Some(ae) => ae.clone(),
            None => return Ok(response),
        };

        // Check if response has a body worth compressing
        let body = match &response.body {
            Some(b) if b.len() >= self.config.min_size => b,
            _ => return Ok(response),
        };

        // Check content type
        let content_type = response
            .headers
            .get("Content-Type")
            .map(|s| s.as_str())
            .unwrap_or("");

        if !self.should_compress_content_type(content_type) {
            return Ok(response);
        }

        // Check if already compressed
        if response.headers.contains_key("Content-Encoding") {
            return Ok(response);
        }

        // Get preferred encoding
        let encoding = match self.get_preferred_encoding(&accept_encoding) {
            Some(e) => e,
            None => return Ok(response),
        };

        // Compress the body
        let compressed = match encoding {
            "gzip" => self.compress_gzip(body)?,
            "deflate" => self.compress_deflate(body)?,
            _ => return Ok(response),
        };

        // Only use compressed version if it's smaller
        if compressed.len() < body.len() {
            tracing::debug!(
                original_size = body.len(),
                compressed_size = compressed.len(),
                encoding = encoding,
                "Compressed response body"
            );

            response.body = Some(Bytes::from(compressed));
            response.headers.insert("Content-Encoding".to_string(), encoding.to_string());
            response.headers.insert("Vary".to_string(), "Accept-Encoding".to_string());
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn create_test_config() -> CompressionConfig {
        CompressionConfig {
            enabled: true,
            level: 6,
            min_size: 100,
            content_types: vec!["application/json".to_string(), "text/".to_string()],
        }
    }

    #[tokio::test]
    async fn test_compression_gzip() {
        let filter = CompressionFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("Accept-Encoding".to_string(), "gzip, deflate".to_string());

        let request = RequestContext::new(
            "GET".to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let body = "x".repeat(1000);
        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from(body));
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let result = filter.on_response(&request, response).await.unwrap();

        assert_eq!(
            result.headers.get("Content-Encoding"),
            Some(&"gzip".to_string())
        );
        assert!(result.body.unwrap().len() < 1000);
    }

    #[tokio::test]
    async fn test_skip_small_responses() {
        let filter = CompressionFilter::new(create_test_config());

        let mut headers = HashMap::new();
        headers.insert("Accept-Encoding".to_string(), "gzip".to_string());

        let request = RequestContext::new(
            "GET".to_string(),
            "/api/data".to_string(),
            headers,
            "192.168.1.1".to_string(),
        );

        let mut response = ResponseContext::new(200);
        response.body = Some(Bytes::from("small")); // Less than min_size
        response.headers.insert("Content-Type".to_string(), "application/json".to_string());

        let result = filter.on_response(&request, response).await.unwrap();

        assert!(!result.headers.contains_key("Content-Encoding"));
    }
}
