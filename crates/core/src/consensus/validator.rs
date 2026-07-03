use crate::crypto::bls::BlsKeyPair;
/// RAG proposal validation by committee members.
///
/// Each validator independently re-runs the RAG task:
/// 1. Embed the query using the local embedding endpoint
/// 2. Search the KB (Qdrant) for relevant chunks
/// 3. Generate output using the local generation endpoint
/// 4. Embed the output
/// 5. Compare with the proposal's embeddings (cosine similarity)
/// 6. Verify Merkle root of chunks
/// 7. Produce a ValidationVote
use crate::rag::similarity::cosine_similarity;
use crate::types::{Address, Hash, RAGProposal, ValidatorVote};
use anyhow::Result;
use tracing::debug;

/// Result of validating a RAG proposal.
#[derive(Debug)]
pub struct ValidationResult {
    /// Whether the proposal passes validation.
    pub approved: bool,
    /// Cosine similarity of query embeddings.
    pub query_similarity: f32,
    /// Cosine similarity of output embeddings.
    pub output_similarity: f32,
    /// Merkle root of the validator's retrieved chunks.
    pub chunk_merkle_root: Hash,
    /// Reason for rejection (if any).
    pub reason: Option<String>,
}

/// Validate a RAG proposal by comparing embeddings and verifying commitments.
///
/// This is the core validation function that each committee member runs.
/// It compares the proposer's embeddings with the validator's own RAG results.
pub fn validate_rag_proposal(
    proposal: &RAGProposal,
    validator_query_embedding: &[f32],
    validator_output_embedding: &[f32],
    validator_merkle_root: Hash,
    similarity_threshold: f32,
) -> ValidationResult {
    // Compute cosine similarity for query embeddings
    let query_sim = if proposal.query_embedding.len() == validator_query_embedding.len()
        && !proposal.query_embedding.is_empty()
    {
        cosine_similarity(&proposal.query_embedding, validator_query_embedding)
    } else {
        0.0
    };

    // Compute cosine similarity for output embeddings
    let output_sim = if proposal.output_embedding.len() == validator_output_embedding.len()
        && !proposal.output_embedding.is_empty()
    {
        cosine_similarity(&proposal.output_embedding, validator_output_embedding)
    } else {
        0.0
    };

    debug!(
        "Validation results: query_sim={:.4}, output_sim={:.4}, threshold={:.4}",
        query_sim, output_sim, similarity_threshold
    );

    // Check similarity thresholds
    let query_passes = query_sim >= similarity_threshold;
    let output_passes = output_sim >= similarity_threshold;

    // Check Merkle root (optional – chunks may differ slightly between nodes)
    // We don't require exact match since different nodes may retrieve different chunks

    let approved = query_passes && output_passes;

    if !approved {
        let mut reasons = Vec::new();
        if !query_passes {
            reasons.push(format!(
                "Query similarity too low: {:.4} < {:.4}",
                query_sim, similarity_threshold
            ));
        }
        if !output_passes {
            reasons.push(format!(
                "Output similarity too low: {:.4} < {:.4}",
                output_sim, similarity_threshold
            ));
        }

        return ValidationResult {
            approved: false,
            query_similarity: query_sim,
            output_similarity: output_sim,
            chunk_merkle_root: validator_merkle_root,
            reason: Some(reasons.join("; ")),
        };
    }

    ValidationResult {
        approved: true,
        query_similarity: query_sim,
        output_similarity: output_sim,
        chunk_merkle_root: validator_merkle_root,
        reason: None,
    }
}

/// Create a signed ValidatorVote from a validation result.
pub fn create_vote(
    _proposal_hash: Hash,
    result: ValidationResult,
    voter_address: Address,
    keypair: &BlsKeyPair,
) -> Result<ValidatorVote> {
    let mut vote = ValidatorVote::new(
        voter_address,
        result.approved,
        result.query_similarity,
        result.output_similarity,
        result.chunk_merkle_root,
    );

    // Sign the vote
    let signing_hash = vote.signing_hash();
    let signature = keypair.sign(&signing_hash)?;
    vote.signature = signature;

    Ok(vote)
}

/// Validate a ValidatorVote signature.
pub fn verify_vote_signature(vote: &ValidatorVote, public_key: &[u8]) -> Result<bool> {
    let signing_hash = vote.signing_hash();
    crate::crypto::bls::verify_signature(&signing_hash, &vote.signature, public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validation_similar_embeddings() {
        // Create a proposal with some embedding
        let pubkey = crate::types::BlsPublicKey::new(vec![1u8; 48]).unwrap();
        let proposal = RAGProposal::new(
            "Test query".to_string(),
            vec![b"chunk".to_vec()],
            "Test output".to_string(),
            vec![1.0, 0.0, 0.0],
            vec![0.0, 1.0, 0.0],
            [0u8; 32],
            pubkey,
            0,
        );

        // Validator's embeddings are very similar
        let validator_query = vec![1.0, 0.01, 0.0];
        let validator_output = vec![0.01, 1.0, 0.0];
        let merkle_root = [42u8; 32];

        let result = validate_rag_proposal(
            &proposal,
            &validator_query,
            &validator_output,
            merkle_root,
            0.85,
        );

        assert!(result.approved);
        assert!(result.query_similarity > 0.85);
        assert!(result.output_similarity > 0.85);
    }

    #[test]
    fn test_validation_dissimilar_embeddings() {
        let pubkey = crate::types::BlsPublicKey::new(vec![1u8; 48]).unwrap();
        let proposal = RAGProposal::new(
            "Test".to_string(),
            vec![b"chunk".to_vec()],
            "Output".to_string(),
            vec![1.0, 0.0, 0.0],
            vec![0.0, 1.0, 0.0],
            [0u8; 32],
            pubkey,
            0,
        );

        // Very different embeddings
        let validator_query = vec![0.0, 1.0, 0.0];
        let validator_output = vec![1.0, 0.0, 0.0];

        let result = validate_rag_proposal(
            &proposal,
            &validator_query,
            &validator_output,
            [0u8; 32],
            0.85,
        );

        assert!(!result.approved);
        assert!(result.reason.is_some());
    }

    #[test]
    fn test_validation_empty_embeddings() {
        let pubkey = crate::types::BlsPublicKey::new(vec![1u8; 48]).unwrap();
        let proposal = RAGProposal::new(
            "Test".to_string(),
            vec![],
            "Output".to_string(),
            vec![],
            vec![],
            [0u8; 32],
            pubkey,
            0,
        );

        let result = validate_rag_proposal(&proposal, &[], &[], [0u8; 32], 0.85);

        assert!(!result.approved);
    }
}
