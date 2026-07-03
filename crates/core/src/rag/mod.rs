/// RAG (Retrieval-Augmented Generation) module.
///
/// Implements the full RAG pipeline:
/// - Embedding computation via HTTP API (Ollama, vLLM, etc.)
/// - Text generation via HTTP API
/// - Knowledge Base indexing (chunking, embedding, Qdrant upsert)
/// - Cosine similarity checks
/// - Full RAG engine orchestration
pub mod client;
pub mod embedder;
pub mod generator;
pub mod kb_indexer;
pub mod rag_engine;
pub mod similarity;
