use super::embedder::Embedder;
/// Knowledge Base indexer – loads documents, chunks them, embeds them,
/// and upserts to Qdrant for vector search.
///
/// Supports:
/// - Markdown files (split by paragraph/headings)
/// - Plain text files (split by paragraph)
/// - JSON files (extract text values, split by field)
///
/// Uses the qdrant-client 1.x builder API.
use crate::crypto::merkle;
use anyhow::{Context, Result};
use qdrant_client::qdrant::{
    CreateCollectionBuilder, Distance, PointStruct, SearchPointsBuilder, UpsertPointsBuilder,
    VectorParamsBuilder,
};
use qdrant_client::Payload;
use qdrant_client::Qdrant;
use std::path::Path;
use tracing::{debug, info, warn};

/// Default chunk size in characters for document splitting.
const DEFAULT_CHUNK_SIZE: usize = 512;

/// Overlap between chunks in characters.
const DEFAULT_CHUNK_OVERLAP: usize = 50;

/// A document chunk with metadata.
#[derive(Debug, Clone)]
pub struct DocumentChunk {
    /// Unique ID for this chunk.
    pub id: String,
    /// The chunk text content.
    pub content: String,
    /// Source file name.
    pub source: String,
    /// Chunk index within the source document.
    pub chunk_index: usize,
    /// SHA-256 hash of the chunk content.
    pub hash: [u8; 32],
}

/// Knowledge Base indexer that manages document ingestion.
pub struct KbIndexer {
    qdrant: Qdrant,
    embedder: Embedder,
    collection_name: String,
    chunk_size: usize,
    chunk_overlap: usize,
}

impl KbIndexer {
    /// Create a new KB indexer.
    pub fn new(qdrant_url: &str, embedder: Embedder, collection_name: String) -> Result<Self> {
        let qdrant = Qdrant::from_url(qdrant_url)
            .build()
            .context("Failed to connect to Qdrant")?;

        Ok(Self {
            qdrant,
            embedder,
            collection_name,
            chunk_size: DEFAULT_CHUNK_SIZE,
            chunk_overlap: DEFAULT_CHUNK_OVERLAP,
        })
    }

    /// Ensure the Qdrant collection exists.
    pub async fn ensure_collection(&self, vector_size: usize) -> Result<()> {
        // Create the collection if it does not exist (ignore "already exists" errors).
        let _ = self
            .qdrant
            .create_collection(
                CreateCollectionBuilder::new(&self.collection_name).vectors_config(
                    VectorParamsBuilder::new(vector_size as u64, Distance::Cosine),
                ),
            )
            .await;

        info!(
            "Collection '{}' ready (vector size: {})",
            self.collection_name, vector_size
        );
        Ok(())
    }

    /// Index all documents from a directory.
    pub async fn index_directory(&self, dir: &Path) -> Result<usize> {
        if !dir.exists() {
            warn!("KB directory does not exist: {:?}", dir);
            return Ok(0);
        }

        let mut total_chunks = 0;

        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.is_file() {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase();

                match ext.as_str() {
                    "md" | "txt" => {
                        let content = std::fs::read_to_string(&path)?;
                        let chunks = self.chunk_text(&content, &path.to_string_lossy());
                        let count = self.index_chunks(&chunks).await?;
                        total_chunks += count;
                        info!("Indexed {} chunks from {:?}", count, path);
                    }
                    "json" => {
                        let content = std::fs::read_to_string(&path)?;
                        let chunks = self.chunk_json(&content, &path.to_string_lossy());
                        let count = self.index_chunks(&chunks).await?;
                        total_chunks += count;
                        info!("Indexed {} chunks from {:?}", count, path);
                    }
                    _ => {
                        debug!("Skipping unsupported file: {:?}", path);
                    }
                }
            }
        }

        info!(
            "KB indexing complete: {} total chunks in collection '{}'",
            total_chunks, self.collection_name
        );
        Ok(total_chunks)
    }

    /// Index a list of document chunks.
    async fn index_chunks(&self, chunks: &[DocumentChunk]) -> Result<usize> {
        if chunks.is_empty() {
            return Ok(0);
        }

        let mut points = Vec::with_capacity(chunks.len());

        for chunk in chunks {
            // Embed the chunk content.
            let embedding = match self.embedder.embed(&chunk.content).await {
                Ok(emb) => emb,
                Err(e) => {
                    warn!("Failed to embed chunk '{}': {}", chunk.id, e);
                    continue;
                }
            };

            // Build a deterministic point ID from the chunk ID (UUID v3 over NAMESPACE_URL).
            let point_id = qdrant_client::qdrant::PointId::from(uuid::Uuid::new_v3(
                &uuid::Uuid::NAMESPACE_URL,
                chunk.id.as_bytes(),
            ));

            // Build the payload: content, source, chunk_index.
            let payload: Payload = serde_json::json!({
                "content": chunk.content,
                "source": chunk.source,
                "chunk_index": chunk.chunk_index as i64,
            })
            .try_into()
            .unwrap_or_default();

            let point = PointStruct::new(point_id, embedding, payload);
            points.push(point);
        }

        if points.is_empty() {
            return Ok(0);
        }

        // Upsert to Qdrant.
        self.qdrant
            .upsert_points(UpsertPointsBuilder::new(&self.collection_name, points))
            .await
            .context("Failed to upsert points to Qdrant")?;

        Ok(chunks.len())
    }

    /// Search the KB for chunks similar to a query embedding.
    ///
    /// Returns `(content, score)` pairs sorted by descending similarity.
    pub async fn search(&self, query_embedding: &[f32], limit: u32) -> Result<Vec<(String, f32)>> {
        let results = self
            .qdrant
            .search_points(
                SearchPointsBuilder::new(
                    &self.collection_name,
                    query_embedding.to_vec(),
                    limit as u64,
                )
                .with_payload(true),
            )
            .await
            .context("Qdrant search failed")?;

        let mut matches = Vec::new();
        for result in results.result {
            let content = result
                .payload
                .get("content")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_default();

            matches.push((content, result.score));
        }

        Ok(matches)
    }

    /// Chunk a text document into pieces.
    fn chunk_text(&self, text: &str, source: &str) -> Vec<DocumentChunk> {
        let mut chunks = Vec::new();
        let chars: Vec<char> = text.chars().collect();

        if chars.len() <= self.chunk_size {
            chunks.push(DocumentChunk {
                id: format!("{}:0", source),
                content: text.to_string(),
                source: source.to_string(),
                chunk_index: 0,
                hash: merkle::hash_data(text.as_bytes()),
            });
            return chunks;
        }

        let mut start = 0;
        let mut index = 0;
        while start < chars.len() {
            let end = (start + self.chunk_size).min(chars.len());
            let chunk_str: String = chars[start..end].iter().collect();

            let chunk_content = chunk_str.clone();
            chunks.push(DocumentChunk {
                id: format!("{}:{}", source, index),
                content: chunk_content,
                source: source.to_string(),
                chunk_index: index,
                hash: merkle::hash_data(chunk_str.as_bytes()),
            });

            start += self.chunk_size - self.chunk_overlap;
            index += 1;
        }

        chunks
    }

    /// Chunk a JSON document by extracting text values.
    fn chunk_json(&self, json_str: &str, source: &str) -> Vec<DocumentChunk> {
        let mut chunks = Vec::new();
        let mut index = 0;

        // Parse JSON and extract string values recursively.
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(json_str) {
            extract_strings(&value, source, &mut chunks, &mut index);
        } else {
            // Fall back to treating as plain text.
            return self.chunk_text(json_str, source);
        }

        chunks
    }
}

/// Recursively extract string values from a JSON value.
fn extract_strings(
    value: &serde_json::Value,
    source: &str,
    chunks: &mut Vec<DocumentChunk>,
    index: &mut usize,
) {
    match value {
        serde_json::Value::String(s) => {
            if !s.is_empty() {
                chunks.push(DocumentChunk {
                    id: format!("{}:{}", source, *index),
                    content: s.clone(),
                    source: source.to_string(),
                    chunk_index: *index,
                    hash: merkle::hash_data(s.as_bytes()),
                });
                *index += 1;
            }
        }
        serde_json::Value::Object(obj) => {
            for (_, v) in obj {
                extract_strings(v, source, chunks, index);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                extract_strings(v, source, chunks, index);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rag::client::LlmClientConfig;

    #[test]
    fn test_chunk_text_small() {
        let indexer = make_test_indexer();
        let chunks = indexer.chunk_text("Short text", "test.md");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].content, "Short text");
    }

    #[test]
    fn test_chunk_text_large() {
        let indexer = make_test_indexer();
        let text = "A".repeat(1200); // Larger than chunk size
        let chunks = indexer.chunk_text(&text, "large.txt");
        assert!(chunks.len() > 1);
    }

    #[test]
    fn test_chunk_json() {
        let indexer = make_test_indexer();
        let json = r#"{"name": "Test", "rules": ["Rule 1", "Rule 2"]}"#;
        let chunks = indexer.chunk_json(json, "test.json");
        assert_eq!(chunks.len(), 3); // "Test", "Rule 1", "Rule 2"
    }

    fn make_test_indexer() -> KbIndexer {
        // Create without a live Qdrant connection (for unit tests of chunking only).
        // Chunk methods don't touch the client.
        KbIndexer {
            qdrant: Qdrant::from_url("http://localhost:6333").build().unwrap(),
            embedder: Embedder::new(LlmClientConfig::default()),
            collection_name: "test".to_string(),
            chunk_size: 512,
            chunk_overlap: 50,
        }
    }
}
