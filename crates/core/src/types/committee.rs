/// Committee and stake types used in PoS consensus.
use crate::types::{Address, Hash};
use serde::{Deserialize, Serialize};

/// Information about the current consensus committee.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitteeInfo {
    /// Ordered list of committee member addresses.
    pub members: Vec<Address>,

    /// The VRF seed used to select this committee.
    pub seed: Vec<u8>,

    /// Block height at which this committee was formed.
    pub formation_height: u64,

    /// Block height at which this committee expires.
    pub expiration_height: u64,

    /// Required agreement threshold (e.g., 0.67 for 2/3).
    pub threshold: f32,
}

impl CommitteeInfo {
    /// Create a new committee info.
    pub fn new(members: Vec<Address>, seed: Vec<u8>, formation_height: u64) -> Self {
        let expiration_height = formation_height + crate::types::COMMITTEE_ROTATION_INTERVAL;
        Self {
            members,
            seed,
            formation_height,
            expiration_height,
            threshold: crate::types::DEFAULT_AGREEMENT_RATIO,
        }
    }

    /// Compute the hash of this committee info for inclusion in block headers.
    pub fn compute_hash(&self) -> Hash {
        use sha2::{Digest, Sha256};
        let mut buf = Vec::new();
        for member in &self.members {
            buf.extend_from_slice(member.as_bytes());
        }
        buf.extend_from_slice(&self.seed);
        buf.extend_from_slice(&self.formation_height.to_le_bytes());
        buf.extend_from_slice(&self.expiration_height.to_le_bytes());
        buf.extend_from_slice(&self.threshold.to_le_bytes());
        let hash = Sha256::digest(&buf);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Check if a given address is a member of this committee.
    pub fn is_member(&self, address: &Address) -> bool {
        self.members.contains(address)
    }

    /// Get the number of committee members.
    pub fn size(&self) -> usize {
        self.members.len()
    }

    /// Get the required number of votes for supermajority.
    pub fn required_votes(&self) -> usize {
        let required = (self.members.len() as f32 * self.threshold).ceil() as usize;
        required.max(1)
    }

    /// Check if this committee is still active at a given height.
    pub fn is_active_at(&self, height: u64) -> bool {
        height >= self.formation_height && height < self.expiration_height
    }

    /// Serialize for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }
}

/// Stake information for a validator.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StakeInfo {
    /// The validator's address.
    pub validator: Address,

    /// Amount staked (in smallest token units). Uses u128 for 18-decimal support.
    pub amount: u128,

    /// Block height when the stake was locked.
    pub lock_height: u64,

    /// Block height when the stake can be unlocked.
    pub unlock_height: u64,

    /// Whether the stake is currently active (not slashed).
    pub active: bool,
}

impl StakeInfo {
    /// Create a new active stake.
    pub fn new(validator: Address, amount: u128, lock_height: u64, unlock_height: u64) -> Self {
        Self {
            validator,
            amount,
            lock_height,
            unlock_height,
            active: true,
        }
    }

    /// Slash this stake (penalty for invalid validation).
    pub fn slash(&mut self, penalty_ratio: f64) -> u128 {
        let penalty = (self.amount as f64 * penalty_ratio) as u128;
        self.amount = self.amount.saturating_sub(penalty);
        if self.amount == 0 {
            self.active = false;
        }
        penalty
    }

    /// Check if the stake is unlocked at a given height.
    pub fn is_unlockable_at(&self, height: u64) -> bool {
        self.active && height >= self.unlock_height
    }

    /// Get the effective weight for committee selection (stake-based).
    pub fn weight(&self) -> u128 {
        if self.active {
            self.amount
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_committee_creation() {
        let members: Vec<Address> = (0..5).map(|i| Address::new([i; 20])).collect();
        let committee = CommitteeInfo::new(members, vec![1, 2, 3], 10);
        assert_eq!(committee.size(), 5);
        assert_eq!(committee.formation_height, 10);
        assert_eq!(committee.expiration_height, 20);
        assert!(committee.is_active_at(15));
        assert!(!committee.is_active_at(20));
        assert!(!committee.is_active_at(5));
    }

    #[test]
    fn test_committee_membership() {
        let addr = Address::new([42u8; 20]);
        let committee = CommitteeInfo::new(vec![addr.clone()], vec![], 0);
        assert!(committee.is_member(&addr));
        assert!(!committee.is_member(&Address::new([0u8; 20])));
    }

    #[test]
    fn test_committee_required_votes() {
        let members: Vec<Address> = (0..5).map(|i| Address::new([i; 20])).collect();
        let committee = CommitteeInfo::new(members, vec![], 0);
        // ceil(5 * 0.67) = ceil(3.35) = 4
        assert_eq!(committee.required_votes(), 4);
    }

    #[test]
    fn test_stake_slashing() {
        let mut stake = StakeInfo::new(Address::new([1; 20]), 1000, 0, 100);
        let penalty = stake.slash(0.1);
        assert_eq!(penalty, 100);
        assert_eq!(stake.amount, 900);
        assert!(stake.active);
    }

    #[test]
    fn test_stake_full_slash() {
        let mut stake = StakeInfo::new(Address::new([1; 20]), 100, 0, 100);
        stake.slash(1.0);
        assert_eq!(stake.amount, 0);
        assert!(!stake.active);
    }

    #[test]
    fn test_stake_weight() {
        let stake = StakeInfo::new(Address::new([1; 20]), 999999999999999999999u128, 0, 100);
        assert_eq!(stake.weight(), 999999999999999999999u128);
    }
}
