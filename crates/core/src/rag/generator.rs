/// Text generation via HTTP API.
///
/// Supports multiple endpoint formats:
/// - Ollama: POST /api/generate with {"model": "...", "prompt": "..."}
/// - OpenAI-compatible: POST /v1/chat/completions with messages format
use super::client::LlmClientConfig;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tracing::debug;

/// Ollama generation request format.
#[derive(Serialize)]
struct OllamaGenerateRequest {
    model: String,
    prompt: String,
    stream: bool,
    options: OllamaOptions,
}

#[derive(Serialize)]
struct OllamaOptions {
    temperature: f32,
    num_predict: u32,
}

/// Ollama generation response format.
#[derive(Deserialize)]
struct OllamaGenerateResponse {
    response: String,
}

/// OpenAI-compatible chat completion request.
#[derive(Serialize)]
struct OpenAIChatRequest {
    model: String,
    messages: Vec<OpenAIMessage>,
    temperature: f32,
    max_tokens: u32,
}

#[derive(Serialize)]
struct OpenAIMessage {
    role: String,
    content: String,
}

/// OpenAI-compatible chat completion response.
#[derive(Deserialize)]
struct OpenAIChatResponse {
    choices: Vec<OpenAIChoice>,
}

#[derive(Deserialize)]
struct OpenAIChoice {
    message: OpenAIResponseMessage,
}

#[derive(Deserialize)]
struct OpenAIResponseMessage {
    content: String,
}

/// HTTP-based text generation client.
pub struct Generator {
    config: LlmClientConfig,
    client: reqwest::Client,
}

impl Generator {
    /// Create a new generator with the given configuration.
    pub fn new(config: LlmClientConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self { config, client }
    }

    /// Generate text from a prompt.
    pub async fn generate(&self, prompt: &str) -> Result<String> {
        let url = &self.config.generation_url;

        debug!(
            "Generating text (prompt: {} chars) via {}",
            prompt.len(),
            url
        );

        if url.contains("/v1/chat/completions") {
            self.generate_openai(prompt).await
        } else {
            self.generate_ollama(prompt).await
        }
    }

    /// Generate using Ollama's /api/generate format.
    async fn generate_ollama(&self, prompt: &str) -> Result<String> {
        let request = OllamaGenerateRequest {
            model: self.config.generation_model.clone(),
            prompt: prompt.to_string(),
            stream: false,
            options: OllamaOptions {
                temperature: 0.3,
                num_predict: 512,
            },
        };

        let response = self
            .client
            .post(&self.config.generation_url)
            .json(&request)
            .send()
            .await
            .context("Generation request failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            bail!("Generation request failed: {} - {}", status, body);
        }

        let result: OllamaGenerateResponse = response
            .json()
            .await
            .context("Failed to parse generation response")?;

        Ok(result.response.trim().to_string())
    }

    /// Generate using OpenAI-compatible /v1/chat/completions format.
    async fn generate_openai(&self, prompt: &str) -> Result<String> {
        let request = OpenAIChatRequest {
            model: self.config.generation_model.clone(),
            messages: vec![
                OpenAIMessage {
                    role: "system".to_string(),
                    content: "You are a helpful AI assistant. Provide concise, accurate answers based on the provided context.".to_string(),
                },
                OpenAIMessage {
                    role: "user".to_string(),
                    content: prompt.to_string(),
                },
            ],
            temperature: 0.3,
            max_tokens: 512,
        };

        let response = self
            .client
            .post(&self.config.generation_url)
            .json(&request)
            .send()
            .await
            .context("Generation request failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            bail!("Generation request failed: {} - {}", status, body);
        }

        let result: OpenAIChatResponse = response
            .json()
            .await
            .context("Failed to parse generation response")?;

        result
            .choices
            .into_iter()
            .next()
            .map(|c| c.message.content.trim().to_string())
            .context("No choices in generation response")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generator_creation() {
        let config = LlmClientConfig::default();
        let _generator = Generator::new(config);
    }
}
