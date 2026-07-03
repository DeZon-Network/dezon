use crate::types::public_key::BlsPublicKey;
use crate::types::signature::BlsSignature;
/// RAG Proposal type – represents a verifiable AI-generated transaction proposal.
///
/// A node creates a RAGProposal by:
/// 1. Embedding the user's query
/// 2. Searching the KB for relevant chunks
/// 3. Generating an LLM output with the retrieved context
/// 4. Embedding the output
/// 5. Computing a Merkle root of the retrieved chunks
/// 6. Signing the proposal
use crate::types::Address;
use crate::types::Hash;
use serde::{Deserialize, Serialize};

/// A RAG Proposal – a structured, verifiable AI-generated transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RAGProposal {
    /// The original query/task that triggers the RAG pipeline.
    pub query: String,

    /// Retrieved document chunks from the Knowledge Base.
    pub chunks: Vec<Vec<u8>>,

    /// SHA-256 hashes of each chunk (for Merkle tree construction).
    pub chunk_hashes: Vec<Hash>,

    /// The generated output text from the LLM.
    pub output_text: String,

    /// Embedding vector of the query (f32 values).
    pub query_embedding: Vec<f32>,

    /// Embedding vector of the generated output (f32 values).
    pub output_embedding: Vec<f32>,

    /// Merkle root commitment to all retrieved chunks.
    pub chunks_merkle_root: Hash,

    /// Public key of the proposer.
    pub proposer_pubkey: BlsPublicKey,

    /// Nonce for replay protection.
    pub nonce: u64,

    /// Maximum gas the proposer will pay (u128 for 18-decimal support).
    pub gas_limit: u128,

    /// Gas price in smallest token unit (u128 for 18-decimal support).
    pub gas_price: u128,

    /// Unix timestamp when the proposal was created.
    pub timestamp: u64,

    /// Signature over all proposal fields.
    pub signature: BlsSignature,
}

impl RAGProposal {
    /// Create a new RAG proposal (unsigned).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        query: String,
        chunks: Vec<Vec<u8>>,
        output_text: String,
        query_embedding: Vec<f32>,
        output_embedding: Vec<f32>,
        chunks_merkle_root: Hash,
        proposer_pubkey: BlsPublicKey,
        nonce: u64,
    ) -> Self {
        // Compute chunk hashes
        let chunk_hashes: Vec<Hash> = chunks.iter().map(|c| Self::hash_chunk(c)).collect();

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self {
            query,
            chunks,
            chunk_hashes,
            output_text,
            query_embedding,
            output_embedding,
            chunks_merkle_root,
            proposer_pubkey,
            nonce,
            gas_limit: crate::types::MAX_GAS_LIMIT,
            gas_price: crate::types::BASE_GAS_PRICE,
            timestamp,
            signature: BlsSignature::new(vec![0u8; 96]).unwrap(),
        }
    }

    /// Compute SHA-256 hash of a single chunk.
    pub fn hash_chunk(chunk: &[u8]) -> Hash {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(chunk);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Serialize this proposal to bytes (for Cap'n Proto or signing).
    /// Signs over all fields except the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.query.as_bytes());
        buf.extend_from_slice(&(self.chunks.len() as u64).to_le_bytes());
        for chunk in &self.chunks {
            buf.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
            buf.extend_from_slice(chunk);
        }
        for hash in &self.chunk_hashes {
            buf.extend_from_slice(hash);
        }
        buf.extend_from_slice(self.output_text.as_bytes());
        buf.extend_from_slice(&Self::serialize_embedding(&self.query_embedding));
        buf.extend_from_slice(&Self::serialize_embedding(&self.output_embedding));
        buf.extend_from_slice(&self.chunks_merkle_root);
        buf.extend_from_slice(self.proposer_pubkey.as_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.gas_limit.to_le_bytes());
        buf.extend_from_slice(&self.gas_price.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf
    }

    /// Serialize an f32 embedding vector to bytes.
    pub fn serialize_embedding(embedding: &[f32]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(embedding.len() * 4);
        for &val in embedding {
            buf.extend_from_slice(&val.to_le_bytes());
        }
        buf
    }

    /// Deserialize an f32 embedding vector from bytes.
    pub fn deserialize_embedding(bytes: &[u8]) -> Vec<f32> {
        bytes
            .chunks_exact(4)
            .map(|chunk| {
                let arr: [u8; 4] = chunk.try_into().unwrap_or([0; 4]);
                f32::from_le_bytes(arr)
            })
            .collect()
    }

    /// Compute the proposal hash (SHA-256 of signing bytes).
    pub fn compute_hash(&self) -> Hash {
        use sha2::{Digest, Sha256};
        let bytes = self.signing_bytes();
        let hash = Sha256::digest(&bytes);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Set the signature on this proposal.
    pub fn set_signature(&mut self, sig: BlsSignature) {
        self.signature = sig;
    }

    /// Check if this proposal is properly signed.
    pub fn is_signed(&self) -> bool {
        !self.signature.is_zero()
    }

    /// Serialize to JSON for file storage / network transfer.
    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Deserialize from JSON.
    pub fn from_json(json: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    /// Serialize to bincode for compact storage / Cap'n Proto payload.
    pub fn to_bincode(&self) -> anyhow::Result<Vec<u8>> {
        Ok(bincode::serialize(self)?)
    }

    /// Deserialize from bincode.
    pub fn from_bincode(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }

    /// Derive the proposer's address from their public key.
    pub fn proposer_address(&self) -> Address {
        Address::from_public_key(self.proposer_pubkey.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pubkey() -> BlsPublicKey {
        BlsPublicKey::new(vec![1u8; 48]).unwrap()
    }

    #[test]
    fn test_proposal_creation() {
        let proposal = RAGProposal::new(
            "What is the maximum voltage?".to_string(),
            vec![b"chunk1 data".to_vec(), b"chunk2 data".to_vec()],
            "The maximum voltage is 240V.".to_string(),
            vec![0.1f32, 0.2, 0.3],
            vec![0.4f32, 0.5, 0.6],
            [1u8; 32],
            test_pubkey(),
            0,
        );
        assert_eq!(proposal.chunks.len(), 2);
        assert_eq!(proposal.chunk_hashes.len(), 2);
        assert!(!proposal.is_signed());
    }

    #[test]
    fn test_embedding_serialization_roundtrip() {
        let embedding = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        let bytes = RAGProposal::serialize_embedding(&embedding);
        let restored = RAGProposal::deserialize_embedding(&bytes);
        assert_eq!(embedding, restored);
    }

    #[test]
    fn test_json_roundtrip() {
        let proposal = RAGProposal::new(
            "Test query".to_string(),
            vec![b"test chunk".to_vec()],
            "Test output".to_string(),
            vec![0.1f32],
            vec![0.2f32],
            [3u8; 32],
            test_pubkey(),
            42,
        );
        let json = proposal.to_json().unwrap();
        let restored: RAGProposal = RAGProposal::from_json(&json).unwrap();
        assert_eq!(restored.query, proposal.query);
        assert_eq!(restored.nonce, proposal.nonce);
    }
}
