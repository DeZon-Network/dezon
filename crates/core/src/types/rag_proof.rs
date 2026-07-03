/// RAG Proof type – cryptographic + semantic proof produced by the committee.
///
/// Combines BLS aggregate signatures, vector similarity scores,
/// context commitments (Merkle roots), and individual validator votes
/// to provide full auditability and reproducibility of RAG decisions.
use crate::types::{Address, Hash};
use serde::{Deserialize, Serialize};

/// A single validator's vote on a RAG proposal.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorVote {
    /// Address of the voting validator.
    pub voter: Address,

    /// Whether the validator approved the proposal.
    pub approved: bool,

    /// Computed cosine similarity of query embeddings.
    pub query_similarity: f32,

    /// Computed cosine similarity of output embeddings.
    pub output_similarity: f32,

    /// Merkle root of the validator's retrieved chunks.
    pub merkle_root: Hash,

    /// Signature of this vote (serialized BLS sig, 48 bytes).
    pub signature: Vec<u8>,
}

impl ValidatorVote {
    /// Create a new validator vote (unsigned).
    pub fn new(
        voter: Address,
        approved: bool,
        query_similarity: f32,
        output_similarity: f32,
        merkle_root: Hash,
    ) -> Self {
        Self {
            voter,
            approved,
            query_similarity,
            output_similarity,
            merkle_root,
            signature: Vec::new(),
        }
    }

    /// Compute the hash of this vote for signing.
    pub fn signing_hash(&self) -> Hash {
        use sha2::{Digest, Sha256};
        let mut buf = Vec::new();
        buf.extend_from_slice(self.voter.as_bytes());
        buf.push(if self.approved { 1 } else { 0 });
        buf.extend_from_slice(&self.query_similarity.to_le_bytes());
        buf.extend_from_slice(&self.output_similarity.to_le_bytes());
        buf.extend_from_slice(&self.merkle_root);
        let hash = Sha256::digest(&buf);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Serialize this vote to bytes (for BLS aggregation proof).
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }
}

/// The complete RAG proof for a transaction.
///
/// Produced by the committee after validating a RAG proposal:
/// - Each validator independently re-runs the RAG task
/// - Computes vector similarity scores
/// - Signs their vote
/// - Committee aggregates BLS signatures and votes
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RAGProof {
    /// Aggregated BLS signature from all approving committee members.
    pub aggregate_signature: Vec<u8>,

    /// Number of signers in the aggregate signature.
    pub signer_count: u32,

    /// Cosine similarity scores for query embeddings from each validator.
    pub query_similarity_scores: Vec<f32>,

    /// Cosine similarity scores for output embeddings from each validator.
    pub output_similarity_scores: Vec<f32>,

    /// Merkle root commitments from each validator.
    pub context_commitments: Vec<Hash>,

    /// Individual validator votes.
    pub validator_votes: Vec<ValidatorVote>,

    /// Supermajority ratio required for approval (e.g. 0.67 = 2/3).
    pub agreement_threshold: f32,

    /// Minimum cosine similarity for a vote to count as valid.
    pub similarity_threshold: f32,

    /// Required number of agreeing validators (2/3 majority).
    pub required_agreement: u32,
}

impl RAGProof {
    /// Create a new RAG proof from collected votes and an aggregate signature.
    ///
    /// # Arguments
    /// * `aggregate_signature` - BLS aggregate signature from approving validators
    /// * `signer_count` - Number of validators who signed
    /// * `validator_votes` - All collected votes (approving and rejecting)
    /// * `agreement_threshold` - Supermajority ratio (e.g. 0.67 for 2/3)
    /// * `similarity_threshold` - Minimum cosine similarity for valid votes (e.g. 0.85)
    /// * `required_agreement` - Absolute number of required agreeing validators
    pub fn new(
        aggregate_signature: Vec<u8>,
        signer_count: u32,
        validator_votes: Vec<ValidatorVote>,
        agreement_threshold: f32,
        similarity_threshold: f32,
        required_agreement: u32,
    ) -> Self {
        let mut query_scores = Vec::new();
        let mut output_scores = Vec::new();
        let mut commitments = Vec::new();

        for vote in &validator_votes {
            query_scores.push(vote.query_similarity);
            output_scores.push(vote.output_similarity);
            commitments.push(vote.merkle_root);
        }

        Self {
            aggregate_signature,
            signer_count,
            query_similarity_scores: query_scores,
            output_similarity_scores: output_scores,
            context_commitments: commitments,
            validator_votes,
            agreement_threshold,
            similarity_threshold,
            required_agreement,
        }
    }

    /// Count the number of approving votes.
    pub fn approval_count(&self) -> usize {
        self.validator_votes.iter().filter(|v| v.approved).count()
    }

    /// Check if the proof meets the 2/3 agreement threshold.
    ///
    /// Uses integer math to avoid floating-point precision issues:
    /// `approvals/total >= threshold - 0.005` so that 2/3 (0.6667) passes
    /// against 0.67.
    pub fn has_supermajority(&self) -> bool {
        if self.validator_votes.is_empty() {
            return false;
        }
        let approvals = self.approval_count() as u64;
        let total = self.validator_votes.len() as u64;
        let threshold_x1000 = (self.agreement_threshold * 1000.0) as u64;
        approvals * 1000 >= total * threshold_x1000.saturating_sub(5)
    }

    /// Check if all approving validators met the similarity threshold.
    pub fn all_above_threshold(&self) -> bool {
        self.validator_votes.iter().all(|v| {
            if v.approved {
                v.query_similarity >= self.similarity_threshold
                    && v.output_similarity >= self.similarity_threshold
            } else {
                true
            }
        })
    }

    /// Check if this proof is fully valid (supermajority + threshold).
    pub fn is_valid(&self) -> bool {
        self.has_supermajority() && self.all_above_threshold()
    }

    /// Compute the average query similarity across all validators.
    pub fn avg_query_similarity(&self) -> f32 {
        if self.query_similarity_scores.is_empty() {
            return 0.0;
        }
        self.query_similarity_scores.iter().sum::<f32>() / self.query_similarity_scores.len() as f32
    }

    /// Compute the average output similarity across all validators.
    pub fn avg_output_similarity(&self) -> f32 {
        if self.output_similarity_scores.is_empty() {
            return 0.0;
        }
        self.output_similarity_scores.iter().sum::<f32>()
            / self.output_similarity_scores.len() as f32
    }

    /// Serialize to bytes for storage in a transaction.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_address(i: u8) -> Address {
        let mut addr = [0u8; 20];
        addr[0] = i;
        Address::new(addr)
    }

    fn make_votes(approved_count: usize, total: usize) -> Vec<ValidatorVote> {
        (0..total)
            .map(|i| {
                ValidatorVote::new(
                    test_address(i as u8),
                    i < approved_count,
                    if i < approved_count { 0.9 } else { 0.7 },
                    if i < approved_count { 0.88 } else { 0.75 },
                    [i as u8; 32],
                )
            })
            .collect()
    }

    #[test]
    fn test_supermajority_3_of_4() {
        let votes = make_votes(3, 4);
        let proof = RAGProof::new(vec![0u8; 48], 3, votes, 0.67, 0.85, 3);
        assert!(proof.has_supermajority());
        assert!(proof.is_valid());
    }

    #[test]
    fn test_no_supermajority_2_of_4() {
        let votes = make_votes(2, 4);
        let proof = RAGProof::new(vec![0u8; 48], 2, votes, 0.67, 0.85, 3);
        assert!(!proof.has_supermajority());
        assert!(!proof.is_valid());
    }

    #[test]
    fn test_below_similarity_threshold() {
        // Votes approve but with low similarity
        let votes: Vec<ValidatorVote> = (0..3)
            .map(|i| {
                ValidatorVote::new(
                    test_address(i as u8),
                    true, // approved
                    0.80, // below 0.85 threshold
                    0.82,
                    [i as u8; 32],
                )
            })
            .collect();
        let proof = RAGProof::new(vec![0u8; 48], 3, votes, 0.85, 0.85, 2);
        assert!(proof.has_supermajority()); // 3/3 approved
        assert!(!proof.all_above_threshold()); // but similarity too low
        assert!(!proof.is_valid());
    }

    #[test]
    fn test_average_similarity() {
        let votes = make_votes(3, 3);
        let proof = RAGProof::new(vec![0u8; 48], 3, votes, 0.85, 0.85, 2);
        assert!((proof.avg_query_similarity() - 0.9).abs() < 0.01);
        assert!((proof.avg_output_similarity() - 0.88).abs() < 0.01);
    }
}
