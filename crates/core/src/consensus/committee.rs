/// Committee management – formation, rotation, and voting.
///
/// Every 10 blocks, a new committee is formed using VRF-seeded randomness.
/// The committee validates RAG proposals and produces aggregated proofs.
/// Requires >2/3 agreement for a proposal to pass.
use crate::crypto::vrf;
use crate::types::{Address, CommitteeInfo, Hash, RAGProof, ValidatorVote};
use crate::types::{DEFAULT_AGREEMENT_RATIO, DEFAULT_SIMILARITY_THRESHOLD};
use anyhow::{bail, Result};
use std::collections::HashMap;
use tracing::{debug, info, warn};

/// Committee manager handling formation, rotation, and vote collection.
pub struct CommitteeManager {
    /// Current active committee.
    current_committee: Option<CommitteeInfo>,

    /// VRF seed for the current epoch.
    current_seed: [u8; 32],

    /// Pending votes for the current proposal being validated.
    pending_votes: HashMap<Hash, Vec<ValidatorVote>>,

    /// Committee size.
    committee_size: usize,

    /// Rotation interval in blocks.
    #[allow(dead_code)]
    rotation_interval: u64,
}

impl CommitteeManager {
    /// Create a new committee manager.
    pub fn new(committee_size: usize, rotation_interval: u64) -> Self {
        Self {
            current_committee: None,
            current_seed: [0u8; 32],
            pending_votes: HashMap::new(),
            committee_size,
            rotation_interval,
        }
    }

    /// Form a new committee from the validator set using VRF-seeded randomness.
    ///
    /// # Arguments
    /// * `seed` - VRF seed for this epoch
    /// * `validators` - Active validators with their stake weights
    /// * `formation_height` - Block height at which the committee is formed
    pub fn form_committee(
        &mut self,
        seed: &[u8],
        validators: &[(Address, u128)],
        formation_height: u64,
    ) -> CommitteeInfo {
        let members = vrf::select_committee(seed, validators, self.committee_size);
        let committee = CommitteeInfo::new(members, seed.to_vec(), formation_height);

        info!(
            "New committee formed at height {}: {} members, seed={}",
            formation_height,
            committee.size(),
            hex::encode(seed)[..16].to_string(),
        );

        self.current_committee = Some(committee.clone());
        if seed.len() >= 32 {
            self.current_seed[..32].copy_from_slice(&seed[..32]);
        }

        committee
    }

    /// Check if the committee needs rotation at a given height.
    pub fn needs_rotation(&self, height: u64) -> bool {
        if let Some(ref committee) = self.current_committee {
            height >= committee.expiration_height
        } else {
            true
        }
    }

    /// Get the current committee.
    pub fn current_committee(&self) -> Option<&CommitteeInfo> {
        self.current_committee.as_ref()
    }

    /// Check if an address is a committee member.
    pub fn is_committee_member(&self, address: &Address) -> bool {
        self.current_committee
            .as_ref()
            .map(|c| c.is_member(address))
            .unwrap_or(false)
    }

    /// Submit a vote for a proposal validation.
    ///
    /// Returns Ok if the vote was accepted, Err if the voter is not
    /// in the committee or already voted.
    pub fn submit_vote(&mut self, proposal_hash: Hash, vote: ValidatorVote) -> Result<()> {
        // Check if voter is in the committee
        if !self.is_committee_member(&vote.voter) {
            bail!("Voter {} is not a committee member", vote.voter);
        }

        let votes = self.pending_votes.entry(proposal_hash).or_default();

        // Check for duplicate votes
        if votes.iter().any(|v| v.voter == vote.voter) {
            bail!("Voter {} already voted on this proposal", vote.voter);
        }

        votes.push(vote);
        debug!(
            "Vote recorded for proposal {}",
            hex::encode(proposal_hash)[..16].to_string()
        );

        Ok(())
    }

    /// Check if enough votes have been collected to finalize a proposal.
    pub fn has_enough_votes(&self, proposal_hash: &Hash) -> bool {
        if let Some(ref committee) = self.current_committee {
            if let Some(votes) = self.pending_votes.get(proposal_hash) {
                return votes.len() >= committee.required_votes();
            }
        }
        false
    }

    /// Try to finalize a RAG proof from collected votes.
    ///
    /// If >2/3 of committee members approved with sufficient similarity,
    /// produces an RAGProof. Otherwise returns None.
    pub fn try_finalize_proof(
        &mut self,
        proposal_hash: &Hash,
        aggregate_signature: Vec<u8>,
    ) -> Option<RAGProof> {
        let committee = self.current_committee.as_ref()?;
        let votes = self.pending_votes.get(proposal_hash)?.clone();

        if votes.len() < committee.required_votes() {
            return None;
        }

        let approvals = votes.iter().filter(|v| v.approved).count();
        let total = votes.len();

        // Reject if the approval ratio is strictly below the threshold.
        // Use integer math with 0.5% tolerance to avoid floating-point issues
        // with exact fractions (e.g., 2/3 ≈ 0.6667 vs threshold 0.67):
        //   approvals/total >= threshold - 0.005
        //   approvals*1000 >= total * (threshold*1000 - 5)
        let threshold_x1000 = (committee.threshold * 1000.0) as u64;
        if (approvals as u64) * 1000 < (total as u64) * threshold_x1000.saturating_sub(5) {
            let ratio = approvals as f32 / total as f32;
            info!(
                "Proposal {} rejected: {}/{} approvals ({:.1}%, need {:.1}%)",
                hex::encode(proposal_hash)[..16].to_string(),
                approvals,
                total,
                ratio * 100.0,
                committee.threshold * 100.0,
            );
            return None;
        }

        // Build the RAG proof.
        // `agreement_threshold` is the supermajority ratio (2/3).
        // `similarity_threshold` is the minimum cosine similarity for valid votes.
        let proof = RAGProof::new(
            aggregate_signature,
            approvals as u32,
            votes,
            DEFAULT_AGREEMENT_RATIO,
            DEFAULT_SIMILARITY_THRESHOLD,
            committee.required_votes() as u32,
        );

        if proof.is_valid() {
            info!(
                "RAG proof finalized for proposal {}: {}/{} approved, avg query sim={:.2}, avg output sim={:.2}",
                hex::encode(proposal_hash)[..16].to_string(),
                proof.approval_count(),
                proof.validator_votes.len(),
                proof.avg_query_similarity(),
                proof.avg_output_similarity(),
            );
            Some(proof)
        } else {
            warn!("RAG proof failed validation (some votes below threshold)");
            None
        }
    }

    /// Clear pending votes for a proposal (after finalization or timeout).
    pub fn clear_votes(&mut self, proposal_hash: &Hash) {
        self.pending_votes.remove(proposal_hash);
    }

    /// Get pending vote count for a proposal.
    pub fn pending_vote_count(&self, proposal_hash: &Hash) -> usize {
        self.pending_votes
            .get(proposal_hash)
            .map(|v| v.len())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_validators(count: usize) -> Vec<(Address, u128)> {
        (0..count)
            .map(|i| {
                let mut bytes = [0u8; 20];
                bytes[0] = i as u8;
                (Address::new(bytes), 100 * (i as u128 + 1))
            })
            .collect()
    }

    #[test]
    fn test_committee_formation() {
        let mut cm = CommitteeManager::new(5, 10);
        let validators = make_validators(10);
        let committee = cm.form_committee(b"test_seed", &validators, 0);

        assert_eq!(committee.size(), 5);
        assert_eq!(committee.formation_height, 0);
        assert_eq!(committee.expiration_height, 10);
    }

    #[test]
    fn test_committee_rotation_check() {
        let mut cm = CommitteeManager::new(5, 10);
        let validators = make_validators(10);
        cm.form_committee(b"seed1", &validators, 0);

        assert!(!cm.needs_rotation(5));
        assert!(cm.needs_rotation(10));
    }

    #[test]
    fn test_vote_collection_and_finalization() {
        let mut cm = CommitteeManager::new(5, 10);
        let validators = make_validators(10);
        let seed = b"test_seed";
        cm.form_committee(seed, &validators, 0);

        let proposal_hash = [42u8; 32];
        let committee_members: Vec<Address> = cm.current_committee().unwrap().members.clone();

        // Submit 4 approving votes (4/5 > 2/3 threshold)
        for i in 0..4 {
            let vote = ValidatorVote::new(
                committee_members[i].clone(),
                true,
                0.90,
                0.88,
                [i as u8; 32],
            );
            cm.submit_vote(proposal_hash, vote).unwrap();
        }

        // Not enough yet (need ceil(5 * 0.67) = 4 votes)
        // Actually we just submitted 4, let's check
        assert!(cm.has_enough_votes(&proposal_hash));

        // 1 rejecting vote
        let reject_vote =
            ValidatorVote::new(committee_members[4].clone(), false, 0.70, 0.72, [4u8; 32]);
        cm.submit_vote(proposal_hash, reject_vote).unwrap();

        // Should finalize with aggregate signature
        let proof = cm.try_finalize_proof(&proposal_hash, vec![0u8; 48]);
        assert!(proof.is_some());
        let proof = proof.unwrap();
        assert_eq!(proof.validator_votes.len(), 5);
        assert_eq!(proof.approval_count(), 4);
    }

    #[test]
    fn test_duplicate_vote_rejected() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators = make_validators(10);
        cm.form_committee(b"seed", &validators, 0);

        let proposal_hash = [1u8; 32];
        let member = cm.current_committee().unwrap().members[0].clone();

        let vote = ValidatorVote::new(member.clone(), true, 0.9, 0.9, [0u8; 32]);
        cm.submit_vote(proposal_hash, vote).unwrap();

        let vote2 = ValidatorVote::new(member, true, 0.9, 0.9, [0u8; 32]);
        assert!(cm.submit_vote(proposal_hash, vote2).is_err());
    }

    #[test]
    fn test_non_member_vote_rejected() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators = make_validators(10);
        cm.form_committee(b"seed", &validators, 0);

        let proposal_hash = [1u8; 32];
        let non_member = Address::new([99u8; 20]);

        let vote = ValidatorVote::new(non_member, true, 0.9, 0.9, [0u8; 32]);
        assert!(cm.submit_vote(proposal_hash, vote).is_err());
    }
}
