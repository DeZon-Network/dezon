/// Embedding computation via HTTP API.
///
/// Supports multiple endpoint formats:
/// - Ollama: POST /api/embed with {"model": "...", "input": "..."}
/// - OpenAI-compatible: POST /v1/embeddings with {"model": "...", "input": "..."}
use super::client::LlmClientConfig;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tracing::debug;

/// Ollama embedding request format.
#[derive(Serialize)]
struct OllamaEmbedRequest {
    model: String,
    input: String,
}

/// Ollama embedding response format.
#[derive(Deserialize)]
struct OllamaEmbedResponse {
    embeddings: Vec<Vec<f32>>,
}

/// OpenAI-compatible embedding response format.
#[derive(Deserialize)]
struct OpenAIEmbedResponse {
    data: Vec<OpenAIEmbedding>,
}

#[derive(Deserialize)]
struct OpenAIEmbedding {
    embedding: Vec<f32>,
    #[allow(dead_code)]
    index: usize,
}

/// HTTP-based embedding client.
pub struct Embedder {
    config: LlmClientConfig,
    client: reqwest::Client,
}

impl Embedder {
    /// Create a new embedder with the given configuration.
    pub fn new(config: LlmClientConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self { config, client }
    }

    /// Embed a single text string into a vector of f32 values.
    pub async fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let url = &self.config.embedding_url;

        debug!("Embedding text ({} chars) via {}", text.len(), url);

        // Detect endpoint type and use appropriate format
        if url.contains("/v1/embeddings") {
            self.embed_openai(text).await
        } else {
            self.embed_ollama(text).await
        }
    }

    /// Embed using Ollama's /api/embed format.
    async fn embed_ollama(&self, text: &str) -> Result<Vec<f32>> {
        let request = OllamaEmbedRequest {
            model: self.config.embedding_model.clone(),
            input: text.to_string(),
        };

        let response = self
            .client
            .post(&self.config.embedding_url)
            .json(&request)
            .send()
            .await
            .context("Embedding request failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            bail!("Embedding request failed: {} - {}", status, body);
        }

        let result: OllamaEmbedResponse = response
            .json()
            .await
            .context("Failed to parse embedding response")?;

        result
            .embeddings
            .into_iter()
            .next()
            .context("No embeddings in response")
    }

    /// Embed using OpenAI-compatible /v1/embeddings format.
    async fn embed_openai(&self, text: &str) -> Result<Vec<f32>> {
        let body = serde_json::json!({
            "model": self.config.embedding_model,
            "input": text,
        });

        let response = self
            .client
            .post(&self.config.embedding_url)
            .json(&body)
            .send()
            .await
            .context("Embedding request failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            bail!("Embedding request failed: {} - {}", status, body);
        }

        let result: OpenAIEmbedResponse = response
            .json()
            .await
            .context("Failed to parse embedding response")?;

        result
            .data
            .into_iter()
            .next()
            .map(|d| d.embedding)
            .context("No embeddings in response")
    }

    /// Check if the embedding endpoint is reachable.
    pub async fn health_check(&self) -> Result<bool> {
        let result = self
            .client
            .get(format!(
                "{}/api/tags",
                self.config.embedding_url.replace("/api/embed", "")
            ))
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await;

        Ok(result.is_ok_and(|r| r.status().is_success()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedder_creation() {
        let config = LlmClientConfig::default();
        let _embedder = Embedder::new(config);
    }

    #[test]
    fn test_ollama_config() {
        let config =
            LlmClientConfig::ollama("http://localhost:11434", "nomic-embed-text", "llama3.2");
        assert_eq!(config.embedding_url, "http://localhost:11434/api/embed");
        assert_eq!(config.generation_url, "http://localhost:11434/api/generate");
    }
}
