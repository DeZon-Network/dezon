/// Committee management – formation, rotation, and voting.
///
/// Every 10 blocks, a new committee is formed using VRF-seeded randomness.
/// Committee members vote on subjects (identified by hash) by submitting
/// signed votes; a subject is finalized once the approving votes reach
/// the committee's required quorum (>2/3 by default).
use crate::crypto::vrf;
use crate::types::{Address, CommitteeInfo, Hash, ValidatorVote};
use anyhow::{bail, Result};
use std::collections::HashMap;
use tracing::{debug, info};

/// Committee manager handling formation, rotation, and vote collection.
pub struct CommitteeManager {
    /// Current active committee.
    current_committee: Option<CommitteeInfo>,

    /// VRF seed for the current epoch.
    current_seed: [u8; 32],

    /// Pending votes, keyed by the hash of the subject being voted on.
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

    /// Submit a vote on a subject.
    ///
    /// Returns Ok if the vote was accepted, Err if the voter is not
    /// in the committee or already voted.
    pub fn submit_vote(&mut self, subject_hash: Hash, vote: ValidatorVote) -> Result<()> {
        // Check if voter is in the committee
        if !self.is_committee_member(&vote.voter) {
            bail!("Voter {} is not a committee member", vote.voter);
        }

        let votes = self.pending_votes.entry(subject_hash).or_default();

        // Check for duplicate votes
        if votes.iter().any(|v| v.voter == vote.voter) {
            bail!("Voter {} already voted on this subject", vote.voter);
        }

        votes.push(vote);
        debug!(
            "Vote recorded for subject {}",
            hex::encode(subject_hash)[..16].to_string()
        );

        Ok(())
    }

    /// Number of approving votes collected for a subject.
    pub fn approval_count(&self, subject_hash: &Hash) -> usize {
        self.pending_votes
            .get(subject_hash)
            .map(|votes| votes.iter().filter(|v| v.approved).count())
            .unwrap_or(0)
    }

    /// Check if enough approving votes have been collected to finalize a subject.
    pub fn has_enough_votes(&self, subject_hash: &Hash) -> bool {
        if let Some(ref committee) = self.current_committee {
            return self.approval_count(subject_hash) >= committee.required_votes();
        }
        false
    }

    /// Clear pending votes for a subject (after finalization or timeout).
    pub fn clear_votes(&mut self, subject_hash: &Hash) {
        self.pending_votes.remove(subject_hash);
    }

    /// Get pending vote count for a subject.
    pub fn pending_vote_count(&self, subject_hash: &Hash) -> usize {
        self.pending_votes
            .get(subject_hash)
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
    fn test_vote_collection_and_quorum() {
        let mut cm = CommitteeManager::new(5, 10);
        let validators = make_validators(10);
        cm.form_committee(b"test_seed", &validators, 0);

        let subject_hash = [42u8; 32];
        let committee_members: Vec<Address> = cm.current_committee().unwrap().members.clone();

        // 3 approving votes is below the quorum of ceil(5 * 0.67) = 4
        for (i, &member) in committee_members.iter().take(3).enumerate() {
            let vote = ValidatorVote::new(member, true, vec![i as u8; 48]);
            cm.submit_vote(subject_hash, vote).unwrap();
        }
        assert!(!cm.has_enough_votes(&subject_hash));

        // A 4th approving vote reaches the quorum
        let vote = ValidatorVote::new(committee_members[3], true, vec![3u8; 48]);
        cm.submit_vote(subject_hash, vote).unwrap();
        assert!(cm.has_enough_votes(&subject_hash));
        assert_eq!(cm.approval_count(&subject_hash), 4);
        assert_eq!(cm.pending_vote_count(&subject_hash), 4);
    }

    #[test]
    fn test_rejecting_votes_do_not_count_toward_quorum() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators = make_validators(10);
        cm.form_committee(b"seed", &validators, 0);

        let subject_hash = [7u8; 32];
        let members = cm.current_committee().unwrap().members.clone();

        // Only 1 of 3 members approves
        for (i, member) in members.iter().enumerate() {
            let vote = ValidatorVote::new(*member, i == 0, vec![i as u8; 48]);
            cm.submit_vote(subject_hash, vote).unwrap();
        }
        assert!(!cm.has_enough_votes(&subject_hash));
        assert_eq!(cm.approval_count(&subject_hash), 1);
        assert_eq!(cm.pending_vote_count(&subject_hash), 3);
    }

    #[test]
    fn test_duplicate_vote_rejected() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators = make_validators(10);
        cm.form_committee(b"seed", &validators, 0);

        let subject_hash = [1u8; 32];
        let member = cm.current_committee().unwrap().members[0];

        let vote = ValidatorVote::new(member, true, vec![0u8; 48]);
        cm.submit_vote(subject_hash, vote).unwrap();

        let vote2 = ValidatorVote::new(member, true, vec![0u8; 48]);
        assert!(cm.submit_vote(subject_hash, vote2).is_err());
    }

    #[test]
    fn test_non_member_vote_rejected() {
        let mut cm = CommitteeManager::new(3, 10);
        let validators = make_validators(10);
        cm.form_committee(b"seed", &validators, 0);

        let subject_hash = [1u8; 32];
        let non_member = Address::new([99u8; 20]);

        let vote = ValidatorVote::new(non_member, true, vec![0u8; 48]);
        assert!(cm.submit_vote(subject_hash, vote).is_err());
    }
}
