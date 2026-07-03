use super::client::LlmClientConfig;
use super::embedder::Embedder;
use super::generator::Generator;
/// RAG Engine – orchestrates the full RAG pipeline.
///
/// Flow:
/// 1. Embed the query
/// 2. Search Qdrant for relevant chunks
/// 3. Build a prompt with retrieved context
/// 4. Generate output via LLM
/// 5. Embed the output
/// 6. Compute Merkle root of chunks
/// 7. Build a RAGProposal
///
/// Used by proposers to create proposals and by validators
/// to independently re-run the RAG task.
use crate::crypto::merkle::MerkleTree;
use crate::types::{BlsPublicKey, BlsSignature, Hash, RAGProposal};
use anyhow::{Context, Result};
use qdrant_client::qdrant::SearchPointsBuilder;
use qdrant_client::Qdrant;
use tracing::{debug, info};

/// Configuration for the RAG engine.
#[derive(Clone)]
pub struct RAGEngineConfig {
    /// Maximum number of chunks to retrieve from the KB.
    pub max_chunks: usize,
    /// Maximum number of tokens for the generated prompt.
    pub max_prompt_tokens: usize,
    /// System prompt for the LLM.
    pub system_prompt: String,
}

impl Default for RAGEngineConfig {
    fn default() -> Self {
        Self {
            max_chunks: 5,
            max_prompt_tokens: 2000,
            system_prompt:
                "You are a helpful AI assistant. Answer based ONLY on the provided context. \
                          If the context doesn't contain enough information, say so."
                    .to_string(),
        }
    }
}

/// The RAG engine orchestrating embed → search → generate → embed flow.
pub struct RAGEngine {
    embedder: Embedder,
    generator: Generator,
    qdrant: Qdrant,
    collection_name: String,
    config: RAGEngineConfig,
}

/// Intermediate result from a RAG execution (before wrapping in a Proposal).
#[derive(Debug)]
pub struct RAGResult {
    /// The original query.
    pub query: String,
    /// Retrieved document chunks.
    pub chunks: Vec<Vec<u8>>,
    /// Generated output text.
    pub output_text: String,
    /// Query embedding vector.
    pub query_embedding: Vec<f32>,
    /// Output embedding vector.
    pub output_embedding: Vec<f32>,
    /// Merkle root of chunks.
    pub chunks_merkle_root: Hash,
}

impl RAGEngine {
    /// Create a new RAG engine.
    pub fn new(
        config: LlmClientConfig,
        qdrant_url: &str,
        collection_name: String,
        engine_config: RAGEngineConfig,
    ) -> Result<Self> {
        let embedder = Embedder::new(config.clone());
        let generator = Generator::new(config);
        let qdrant = Qdrant::from_url(qdrant_url)
            .build()
            .context("Failed to connect to Qdrant")?;

        Ok(Self {
            embedder,
            generator,
            qdrant,
            collection_name,
            config: engine_config,
        })
    }

    /// Execute the full RAG pipeline for a query.
    pub async fn execute_rag(&self, query: &str) -> Result<RAGResult> {
        info!("Executing RAG for query: {}", query);

        // Step 1: Embed the query
        debug!("Step 1: Embedding query...");
        let query_embedding = self
            .embedder
            .embed(query)
            .await
            .context("Failed to embed query")?;

        // Step 2: Search KB for relevant chunks
        debug!("Step 2: Searching KB...");
        let chunks = self.search_kb(&query_embedding).await?;

        if chunks.is_empty() {
            debug!("No relevant chunks found in KB");
        }

        // Step 3: Build prompt with context
        debug!("Step 3: Building prompt with {} chunks...", chunks.len());
        let prompt = self.build_prompt(query, &chunks);

        // Step 4: Generate output
        debug!("Step 4: Generating output...");
        let output_text = self
            .generator
            .generate(&prompt)
            .await
            .context("Failed to generate output")?;

        // Step 5: Embed the output
        debug!("Step 5: Embedding output...");
        let output_embedding = self
            .embedder
            .embed(&output_text)
            .await
            .context("Failed to embed output")?;

        // Step 6: Compute Merkle root of chunks
        debug!("Step 6: Computing Merkle root...");
        let tree = MerkleTree::from_chunks(&chunks);
        let chunks_merkle_root = tree.root();

        info!(
            "RAG complete: query_sim_dim={}, output_sim_dim={}, chunks={}, merkle_root={}",
            query_embedding.len(),
            output_embedding.len(),
            chunks.len(),
            hex::encode(chunks_merkle_root)[..16].to_string(),
        );

        Ok(RAGResult {
            query: query.to_string(),
            chunks,
            output_text,
            query_embedding,
            output_embedding,
            chunks_merkle_root,
        })
    }

    /// Search the KB using a query embedding.
    async fn search_kb(&self, query_embedding: &[f32]) -> Result<Vec<Vec<u8>>> {
        let results = self
            .qdrant
            .search_points(
                SearchPointsBuilder::new(
                    &self.collection_name,
                    query_embedding.to_vec(),
                    self.config.max_chunks as u64,
                )
                .with_payload(true),
            )
            .await
            .context("Qdrant search failed")?;

        let mut chunks = Vec::new();
        for result in &results.result {
            if let Some(content_value) = result.payload.get("content") {
                if let Some(s) = content_value.as_str() {
                    chunks.push(s.as_bytes().to_vec());
                }
            }
        }

        Ok(chunks)
    }

    /// Build a prompt from the query and retrieved chunks.
    fn build_prompt(&self, query: &str, chunks: &[Vec<u8>]) -> String {
        let mut context = String::new();
        for (i, chunk) in chunks.iter().enumerate() {
            if let Ok(text) = std::str::from_utf8(chunk) {
                context.push_str(&format!("\n[Chunk {}]:\n{}\n", i + 1, text));
            }
        }

        format!(
            "{}\n\n## Context\n{}\n\n## Query\n{}\n\n## Instructions\nAnswer the query based on the provided context. Be concise and factual.",
            self.config.system_prompt,
            context,
            query
        )
    }

    /// Convert a RAG result into a signed RAGProposal.
    pub fn create_proposal(
        &self,
        result: RAGResult,
        pubkey: BlsPublicKey,
        signature: BlsSignature,
        nonce: u64,
    ) -> RAGProposal {
        let mut proposal = RAGProposal::new(
            result.query,
            result.chunks,
            result.output_text,
            result.query_embedding,
            result.output_embedding,
            result.chunks_merkle_root,
            pubkey,
            nonce,
        );
        proposal.signature = signature;
        proposal
    }
}
