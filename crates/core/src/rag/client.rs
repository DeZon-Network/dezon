/// HTTP client configuration for embedding and generation endpoints.
use serde::{Deserialize, Serialize};

/// Configuration for the LLM/embedding HTTP clients.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LlmClientConfig {
    /// HTTP endpoint URL for embeddings (e.g., "http://localhost:11434/api/embed").
    pub embedding_url: String,

    /// HTTP endpoint URL for text generation (e.g., "http://localhost:11434/api/generate").
    pub generation_url: String,

    /// Timeout in seconds for HTTP requests.
    pub timeout_secs: u64,

    /// Model name for embedding (e.g., "nomic-embed-text").
    pub embedding_model: String,

    /// Model name for generation (e.g., "llama3.2").
    pub generation_model: String,
}

impl Default for LlmClientConfig {
    fn default() -> Self {
        Self {
            embedding_url: "http://localhost:11434/api/embed".to_string(),
            generation_url: "http://localhost:11434/api/generate".to_string(),
            timeout_secs: 60,
            embedding_model: "nomic-embed-text".to_string(),
            generation_model: "llama3.2".to_string(),
        }
    }
}

impl LlmClientConfig {
    /// Create from separate endpoint URLs.
    pub fn new(embedding_url: String, generation_url: String) -> Self {
        Self {
            embedding_url,
            generation_url,
            ..Default::default()
        }
    }

    /// Create for Ollama (default ports and endpoints).
    pub fn ollama(host: &str, embedding_model: &str, generation_model: &str) -> Self {
        Self {
            embedding_url: format!("{}/api/embed", host),
            generation_url: format!("{}/api/generate", host),
            embedding_model: embedding_model.to_string(),
            generation_model: generation_model.to_string(),
            ..Default::default()
        }
    }

    /// Create for vLLM or OpenAI-compatible servers.
    pub fn openai_compatible(
        base_url: &str,
        embedding_model: &str,
        generation_model: &str,
    ) -> Self {
        Self {
            embedding_url: format!("{}/v1/embeddings", base_url),
            generation_url: format!("{}/v1/chat/completions", base_url),
            embedding_model: embedding_model.to_string(),
            generation_model: generation_model.to_string(),
            ..Default::default()
        }
    }
}
