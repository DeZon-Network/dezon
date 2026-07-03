/// Proof-of-Stake (PoS) validator management.
///
/// Manages the validator set, stake tracking, and weight-based
/// selection for committee membership and block proposal.
use crate::chain::state::State;
use crate::crypto::vrf;
use crate::types::{Address, StakeInfo};
use anyhow::Result;
use std::collections::HashMap;
use tracing::info;

/// PoS manager for validator set and stake operations.
pub struct PosManager {
    validators: HashMap<Address, StakeInfo>,
}

impl PosManager {
    /// Create a new PoS manager (empty validator set).
    pub fn new() -> Self {
        Self {
            validators: HashMap::new(),
        }
    }

    /// Load validator set from the chain state.
    pub fn load_from_state(state: &State) -> Result<Self> {
        let stakes = state.get_active_stakes()?;
        let mut validators = HashMap::new();
        for stake in stakes {
            validators.insert(stake.validator, stake);
        }
        info!("Loaded {} active validators", validators.len());
        Ok(Self { validators })
    }

    /// Register a new validator with stake.
    pub fn add_validator(&mut self, stake: StakeInfo) {
        let addr = stake.validator;
        self.validators.insert(addr, stake);
    }

    /// Remove a validator.
    pub fn remove_validator(&mut self, address: &Address) {
        self.validators.remove(address);
    }

    /// Get a validator's stake info.
    pub fn get_validator(&self, address: &Address) -> Option<&StakeInfo> {
        self.validators.get(address)
    }

    /// Get all validators as (address, stake_weight) pairs.
    /// Uses u128 for 18-decimal stake weights.
    pub fn validator_weights(&self) -> Vec<(Address, u128)> {
        self.validators
            .iter()
            .filter(|(_, s)| s.active)
            .map(|(a, s)| (*a, s.weight()))
            .collect()
    }

    /// Get the total active stake.
    pub fn total_stake(&self) -> u128 {
        self.validators
            .values()
            .filter(|s| s.active)
            .map(|s| s.amount)
            .sum()
    }

    /// Select the block proposer from the validator set.
    /// Uses VRF-seeded stake-weighted selection.
    pub fn select_proposer(&self, seed: &[u8]) -> Option<Address> {
        let weights = self.validator_weights();
        if weights.is_empty() {
            return None;
        }
        vrf::select_proposer(seed, &weights)
    }

    /// Check if an address is a registered validator.
    pub fn is_validator(&self, address: &Address) -> bool {
        self.validators
            .get(address)
            .map(|s| s.active)
            .unwrap_or(false)
    }

    /// Get the number of active validators.
    pub fn validator_count(&self) -> usize {
        self.validators.iter().filter(|(_, s)| s.active).count()
    }

    /// Slash a validator for misbehavior.
    pub fn slash(&mut self, address: &Address, ratio: f64) -> Option<u128> {
        if let Some(stake) = self.validators.get_mut(address) {
            let penalty = stake.slash(ratio);
            Some(penalty)
        } else {
            None
        }
    }
}

impl Default for PosManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pos_manager() {
        let mut pos = PosManager::new();
        let addr1 = Address::new([1u8; 20]);
        let addr2 = Address::new([2u8; 20]);

        pos.add_validator(StakeInfo::new(addr1.clone(), 1000, 0, 100));
        pos.add_validator(StakeInfo::new(addr2.clone(), 2000, 0, 100));

        assert_eq!(pos.validator_count(), 2);
        assert_eq!(pos.total_stake(), 3000);

        let proposer = pos.select_proposer(b"test seed");
        assert!(proposer.is_some());
        assert!(proposer.as_ref().map_or(false, |a| pos.is_validator(a)));
    }

    #[test]
    fn test_slashing() {
        let mut pos = PosManager::new();
        let addr = Address::new([1u8; 20]);

        pos.add_validator(StakeInfo::new(addr.clone(), 1000, 0, 100));
        assert_eq!(pos.total_stake(), 1000);

        let penalty = pos.slash(&addr, 0.5);
        assert_eq!(penalty, Some(500));
        assert_eq!(pos.total_stake(), 500);
        assert!(pos.is_validator(&addr)); // Still active with 500 remaining
    }
}
