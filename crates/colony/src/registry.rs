//! Colony registry – on-main-chain registry of all Colonies.
//!
//! Every Colony that is launched on Dezon is registered here with:
//! - Its unique [`ColonyId`] (32-byte identifier)
//! - The creator/owner address
//! - The Colony's chain parameters (committee size, block timeout, etc.)
//! - Genesis hash commitment
//! - Current lifecycle state
//! - Bridge escrow amount
//!
//! The lifecycle state machine is:
//!
//! ```text
//!   Pending → Active → Paused → Active  (toggle pause)
//!            Active → Terminated        (owner terminates)
//!            Paused → Terminated         (owner terminates)
//!            Pending → Terminated         (cancellation)
//! ```

use anyhow::{bail, Result};
use dezon_core::types::{Address, ChainParams, ColonyId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Lifecycle state
// ---------------------------------------------------------------------------

/// Lifecycle states a Colony can be in.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColonyState {
    /// Pending — staking initiated, awaiting confirmation.
    Pending,

    /// Actively producing blocks with independent consensus.
    Active,

    /// Temporarily paused by the owner (no block production, but data preserved).
    Paused,

    /// Permanently terminated (owner action, slash, or cancellation).
    Terminated,
}

impl std::fmt::Display for ColonyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Active => write!(f, "active"),
            Self::Paused => write!(f, "paused"),
            Self::Terminated => write!(f, "terminated"),
        }
    }
}

impl ColonyState {
    /// Returns true if the Colony can produce blocks.
    pub fn is_producing(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns true if the Colony is in a terminal (non-recoverable) state.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminated)
    }

    /// Returns true if bridge withdrawals are allowed.
    pub fn allows_withdrawal(&self) -> bool {
        matches!(self, Self::Terminated | Self::Paused)
    }
}

// ---------------------------------------------------------------------------
// Colony descriptor (the on-chain record)
// ---------------------------------------------------------------------------

/// The on-main-chain record for a single Colony.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColonyRecord {
    /// Unique Colony identifier.
    pub colony_id: ColonyId,

    /// Creator/owner address (pays escrow, can pause/terminate).
    pub owner: Address,

    /// Current lifecycle state.
    pub state: ColonyState,

    /// Per-chain parameters (committee size, block timeout, etc.).
    pub params: ChainParams,

    /// Genesis block hash (set on activation).
    pub genesis_hash: Option<[u8; 32]>,

    /// Latest checkpoint height on the main chain.
    pub latest_checkpoint_height: u64,

    /// Escrow amount locked on the main chain for bridge backing.
    pub escrow_amount: u128,

    /// Total tokens bridged into this Colony (main → Colony).
    pub bridged_in: u128,

    /// Total tokens bridged out of this Colony (Colony → main).
    pub bridged_out: u128,

    /// Block height at which the Colony was proposed.
    pub proposed_at: u64,

    /// Block height at which the Colony was activated (if active).
    pub activated_at: Option<u64>,

    /// Nonce used in ColonyId derivation (for replay protection).
    pub nonce: u64,

    /// Optional reason for termination (slash, owner close, etc.).
    pub termination_reason: Option<String>,
}

impl ColonyRecord {
    /// Create a new pending Colony record.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        colony_id: ColonyId,
        owner: Address,
        params: ChainParams,
        escrow_amount: u128,
        proposed_at: u64,
        nonce: u64,
    ) -> Self {
        Self {
            colony_id,
            owner,
            state: ColonyState::Pending,
            params,
            genesis_hash: None,
            latest_checkpoint_height: 0,
            escrow_amount,
            bridged_in: 0,
            bridged_out: 0,
            proposed_at,
            activated_at: None,
            nonce,
            termination_reason: None,
        }
    }

    /// Check if this Colony is owned by the given address.
    pub fn is_owned_by(&self, address: &Address) -> bool {
        &self.owner == address
    }

    /// Check if the bridge is solvent (bridged_out ≤ escrow + bridged_in).
    pub fn is_solvent(&self) -> bool {
        self.bridged_out <= self.escrow_amount.saturating_add(self.bridged_in)
    }

    /// Available amount for bridging out (escrow + bridged_in - bridged_out).
    pub fn available_bridge_capacity(&self) -> u128 {
        self.escrow_amount
            .saturating_add(self.bridged_in)
            .saturating_sub(self.bridged_out)
    }

    /// Serialize for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }
}

// ---------------------------------------------------------------------------
// Valid state transitions
// ---------------------------------------------------------------------------

/// Validate a state transition. Returns `Ok(())` if valid, `Err` otherwise.
pub fn validate_transition(from: &ColonyState, to: &ColonyState) -> Result<()> {
    match (from, to) {
        // Pending → Active (activation)
        (ColonyState::Pending, ColonyState::Active) => Ok(()),
        // Pending → Terminated (cancellation)
        (ColonyState::Pending, ColonyState::Terminated) => Ok(()),
        // Active → Paused (owner pause)
        (ColonyState::Active, ColonyState::Paused) => Ok(()),
        // Paused → Active (owner resume)
        (ColonyState::Paused, ColonyState::Active) => Ok(()),
        // Active → Terminated (owner terminates)
        (ColonyState::Active, ColonyState::Terminated) => Ok(()),
        // Paused → Terminated (owner terminates while paused)
        (ColonyState::Paused, ColonyState::Terminated) => Ok(()),
        // Same state (idempotent)
        (a, b) if a == b => Ok(()),
        // Everything else is invalid
        _ => bail!("Invalid Colony state transition: {} → {}", from, to),
    }
}

// ---------------------------------------------------------------------------
// Colony Registry (in-memory, backed by persistent storage later)
// ---------------------------------------------------------------------------

/// The on-main-chain Colony registry.
///
/// Tracks all registered Colonies, validates state transitions, and provides
/// lookup by `ColonyId`. In production, this would be backed by the main chain's
/// state trie / RocksDB column family.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ColonyRegistry {
    /// All registered Colonies, keyed by `ColonyId`.
    colonies: HashMap<[u8; 32], ColonyRecord>,

    /// Global nonce counter for ColonyId derivation.
    next_nonce: u64,
}

impl ColonyRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            colonies: HashMap::new(),
            next_nonce: 1,
        }
    }

    /// Propose a new Colony.
    ///
    /// # Arguments
    /// * `owner` - Address of the creator (must sign the proposal transaction)
    /// * `name` - Human-readable name for the Colony
    /// * `escrow_amount` - Amount of tokens to lock as escrow for bridge backing
    /// * `params_override` - Optional custom parameters (uses defaults if None)
    /// * `height` - Current main chain block height (for the `proposed_at` field)
    ///
    /// Returns the new `ColonyRecord` on success.
    pub fn propose_colony(
        &mut self,
        owner: Address,
        name: String,
        escrow_amount: u128,
        params_override: Option<ChainParams>,
        height: u64,
    ) -> Result<ColonyRecord> {
        // Derive ColonyId from owner + nonce
        let nonce = self.next_nonce;
        self.next_nonce += 1;

        let colony_id = ColonyId::derive(owner.as_bytes(), nonce);
        let params =
            params_override.unwrap_or_else(|| ChainParams::colony_default(colony_id, name.clone()));

        let record = ColonyRecord::new(colony_id, owner, params, escrow_amount, height, nonce);

        info!(
            "Colony proposed: id={}, name={}, escrow={}, nonce={}",
            colony_id.short_display(),
            name,
            escrow_amount,
            nonce,
        );

        self.colonies.insert(colony_id.0, record.clone());
        Ok(record)
    }

    /// Activate a pending Colony.
    ///
    /// Sets the genesis hash and transitions to `Active`.
    pub fn activate_colony(
        &mut self,
        colony_id: &ColonyId,
        genesis_hash: [u8; 32],
        height: u64,
    ) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        validate_transition(&record.state, &ColonyState::Active)?;
        record.state = ColonyState::Active;
        record.genesis_hash = Some(genesis_hash);
        record.activated_at = Some(height);

        info!(
            "Colony activated: id={}, genesis={}",
            colony_id.short_display(),
            hex::encode(&genesis_hash[..8]),
        );
        Ok(())
    }

    /// Pause an active Colony.
    pub fn pause_colony(&mut self, colony_id: &ColonyId) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        validate_transition(&record.state, &ColonyState::Paused)?;
        record.state = ColonyState::Paused;
        info!("Colony paused: id={}", colony_id.short_display());
        Ok(())
    }

    /// Resume a paused Colony.
    pub fn resume_colony(&mut self, colony_id: &ColonyId) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        validate_transition(&record.state, &ColonyState::Active)?;
        record.state = ColonyState::Active;
        info!("Colony resumed: id={}", colony_id.short_display());
        Ok(())
    }

    /// Terminate an active or paused Colony (owner action).
    pub fn terminate_colony(&mut self, colony_id: &ColonyId, reason: Option<String>) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        validate_transition(&record.state, &ColonyState::Terminated)?;
        record.state = ColonyState::Terminated;
        record.termination_reason = reason;
        info!(
            "Colony terminated: id={}, reason={:?}",
            colony_id.short_display(),
            record.termination_reason,
        );
        Ok(())
    }

    /// Slash a Colony (punishment for misbehavior) — terminates and confiscates escrow.
    pub fn slash_colony(&mut self, colony_id: &ColonyId) -> Result<u128> {
        let record = self.get_mut(colony_id)?;
        validate_transition(&record.state, &ColonyState::Terminated)?;
        let confiscated = record.escrow_amount;
        record.escrow_amount = 0;
        record.state = ColonyState::Terminated;
        record.termination_reason = Some("slashed".to_string());
        warn!(
            "Colony slashed: id={}, confiscated={}",
            colony_id.short_display(),
            confiscated,
        );
        Ok(confiscated)
    }

    /// Update the latest checkpoint height for a Colony.
    pub fn update_checkpoint(&mut self, colony_id: &ColonyId, height: u64) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        record.latest_checkpoint_height = height;
        Ok(())
    }

    /// Record tokens bridged into a Colony (main → Colony).
    pub fn record_bridge_in(&mut self, colony_id: &ColonyId, amount: u128) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        record.bridged_in = record.bridged_in.saturating_add(amount);
        Ok(())
    }

    /// Record tokens bridged out of a Colony (Colony → main).
    pub fn record_bridge_out(&mut self, colony_id: &ColonyId, amount: u128) -> Result<()> {
        let record = self.get_mut(colony_id)?;
        if amount > record.available_bridge_capacity() {
            bail!(
                "Bridge overdraft: trying to bridge out {} but capacity is {}",
                amount,
                record.available_bridge_capacity(),
            );
        }
        record.bridged_out = record.bridged_out.saturating_add(amount);
        Ok(())
    }

    /// Look up a Colony by ID (immutable).
    pub fn get(&self, colony_id: &ColonyId) -> Option<&ColonyRecord> {
        self.colonies.get(&colony_id.0)
    }

    /// Look up a Colony by ID (mutable).
    pub fn get_mut(&mut self, colony_id: &ColonyId) -> Result<&mut ColonyRecord> {
        self.colonies
            .get_mut(&colony_id.0)
            .ok_or_else(|| anyhow::anyhow!("Colony not found: {}", colony_id.short_display()))
    }

    /// Get all Colony IDs.
    pub fn list_colony_ids(&self) -> Vec<&ColonyId> {
        self.colonies.values().map(|r| &r.colony_id).collect()
    }

    /// Get all Colonies in a given state.
    pub fn list_by_state(&self, state: &ColonyState) -> Vec<&ColonyRecord> {
        self.colonies
            .values()
            .filter(|r| &r.state == state)
            .collect()
    }

    /// Get the total number of registered Colonies.
    pub fn len(&self) -> usize {
        self.colonies.len()
    }

    /// Check if the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.colonies.is_empty()
    }

    /// Serialize the registry for persistence.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Deserialize the registry from persistence.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_address(i: u8) -> Address {
        let mut addr = [0u8; 20];
        addr[0] = i;
        Address::new(addr)
    }

    #[test]
    fn test_state_transitions() {
        assert!(validate_transition(&ColonyState::Pending, &ColonyState::Active).is_ok());
        assert!(validate_transition(&ColonyState::Pending, &ColonyState::Terminated).is_ok());
        assert!(validate_transition(&ColonyState::Active, &ColonyState::Paused).is_ok());
        assert!(validate_transition(&ColonyState::Paused, &ColonyState::Active).is_ok());
        assert!(validate_transition(&ColonyState::Active, &ColonyState::Terminated).is_ok());
        assert!(validate_transition(&ColonyState::Paused, &ColonyState::Terminated).is_ok());

        // Invalid transitions
        assert!(validate_transition(&ColonyState::Active, &ColonyState::Pending).is_err());
        assert!(validate_transition(&ColonyState::Terminated, &ColonyState::Active).is_err());
        assert!(validate_transition(&ColonyState::Terminated, &ColonyState::Paused).is_err());
        assert!(validate_transition(&ColonyState::Pending, &ColonyState::Paused).is_err());
    }

    #[test]
    fn test_state_properties() {
        assert!(ColonyState::Active.is_producing());
        assert!(!ColonyState::Paused.is_producing());
        assert!(!ColonyState::Pending.is_producing());

        assert!(ColonyState::Terminated.is_terminal());
        assert!(!ColonyState::Active.is_terminal());
        assert!(!ColonyState::Paused.is_terminal());
        assert!(!ColonyState::Pending.is_terminal());

        assert!(ColonyState::Terminated.allows_withdrawal());
        assert!(ColonyState::Paused.allows_withdrawal());
        assert!(!ColonyState::Active.allows_withdrawal());
        assert!(!ColonyState::Pending.allows_withdrawal());
    }

    #[test]
    fn test_propose_and_lookup() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let record = registry
            .propose_colony(owner.clone(), "test-colony".to_string(), 1000, None, 10)
            .unwrap();

        assert_eq!(record.state, ColonyState::Pending);
        assert!(record.is_owned_by(&owner));
        assert_eq!(record.escrow_amount, 1000);
        assert_eq!(record.proposed_at, 10);
        assert!(record.genesis_hash.is_none());

        // Can look up by ID
        let found = registry.get(&record.colony_id).unwrap();
        assert_eq!(found.colony_id, record.colony_id);
    }

    #[test]
    fn test_propose_generates_unique_ids() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let r1 = registry
            .propose_colony(owner.clone(), "a".into(), 100, None, 1)
            .unwrap();
        let r2 = registry
            .propose_colony(owner.clone(), "b".into(), 200, None, 2)
            .unwrap();

        assert_ne!(r1.colony_id, r2.colony_id);
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn test_lifecycle_full_cycle() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let colony_id = registry
            .propose_colony(owner.clone(), "lifecycle".into(), 5000, None, 1)
            .unwrap()
            .colony_id;

        // Activate
        registry.activate_colony(&colony_id, [42u8; 32], 5).unwrap();
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.state, ColonyState::Active);
        assert_eq!(record.genesis_hash, Some([42u8; 32]));
        assert_eq!(record.activated_at, Some(5));

        // Pause
        registry.pause_colony(&colony_id).unwrap();
        assert_eq!(registry.get(&colony_id).unwrap().state, ColonyState::Paused);

        // Resume
        registry.resume_colony(&colony_id).unwrap();
        assert_eq!(registry.get(&colony_id).unwrap().state, ColonyState::Active);

        // Terminate
        registry
            .terminate_colony(&colony_id, Some("owner close".to_string()))
            .unwrap();
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.state, ColonyState::Terminated);
        assert_eq!(record.termination_reason, Some("owner close".to_string()));
    }

    #[test]
    fn test_slash_confiscates_escrow() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let colony_id = registry
            .propose_colony(owner.clone(), "slash-me".into(), 10_000, None, 1)
            .unwrap()
            .colony_id;

        registry.activate_colony(&colony_id, [0u8; 32], 5).unwrap();
        let confiscated = registry.slash_colony(&colony_id).unwrap();

        assert_eq!(confiscated, 10_000);
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.state, ColonyState::Terminated);
        assert_eq!(record.escrow_amount, 0);
        assert_eq!(record.termination_reason, Some("slashed".to_string()));
    }

    #[test]
    fn test_invalid_transitions_fail() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let colony_id = registry
            .propose_colony(owner.clone(), "invalid".into(), 100, None, 1)
            .unwrap()
            .colony_id;

        // Can't pause a pending Colony
        assert!(registry.pause_colony(&colony_id).is_err());

        // Activate it
        registry.activate_colony(&colony_id, [0u8; 32], 5).unwrap();
        // Can't pause then resume is fine, but Active→Pending should fail
        // (there's no direct method for that, so test that resume while already
        // active is idempotent Ok, then terminate prevents further transitions)
        registry.pause_colony(&colony_id).unwrap();
        registry.resume_colony(&colony_id).unwrap(); // Paused → Active OK

        // Terminate it, then can't resume or pause
        registry.terminate_colony(&colony_id, None).unwrap();
        assert!(registry.resume_colony(&colony_id).is_err());
        assert!(registry.pause_colony(&colony_id).is_err());
    }

    #[test]
    fn test_bridge_accounting() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let colony_id = registry
            .propose_colony(owner.clone(), "bridge-test".into(), 1_000_000, None, 1)
            .unwrap()
            .colony_id;

        registry.activate_colony(&colony_id, [0u8; 32], 5).unwrap();

        // Bridge in 500K
        registry.record_bridge_in(&colony_id, 500_000).unwrap();
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.bridged_in, 500_000);
        assert_eq!(record.available_bridge_capacity(), 1_500_000);

        // Bridge out 300K
        registry.record_bridge_out(&colony_id, 300_000).unwrap();
        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.bridged_out, 300_000);
        assert_eq!(record.available_bridge_capacity(), 1_200_000);
        assert!(record.is_solvent());

        // Try to overdraw
        assert!(registry.record_bridge_out(&colony_id, 2_000_000).is_err());
    }

    #[test]
    fn test_checkpoint_update() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let colony_id = registry
            .propose_colony(owner.clone(), "ckpt".into(), 100, None, 1)
            .unwrap()
            .colony_id;

        registry.activate_colony(&colony_id, [0u8; 32], 5).unwrap();
        registry.update_checkpoint(&colony_id, 100).unwrap();

        let record = registry.get(&colony_id).unwrap();
        assert_eq!(record.latest_checkpoint_height, 100);
    }

    #[test]
    fn test_list_by_state() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let c1 = registry
            .propose_colony(owner.clone(), "c1".into(), 100, None, 1)
            .unwrap()
            .colony_id;
        let _c2 = registry
            .propose_colony(owner.clone(), "c2".into(), 200, None, 2)
            .unwrap()
            .colony_id;
        let _c3 = registry
            .propose_colony(owner.clone(), "c3".into(), 300, None, 3)
            .unwrap()
            .colony_id;

        registry.activate_colony(&c1, [1u8; 32], 5).unwrap();
        // c2 and c3 stay pending

        let active = registry.list_by_state(&ColonyState::Active);
        let pending = registry.list_by_state(&ColonyState::Pending);
        assert_eq!(active.len(), 1);
        assert_eq!(pending.len(), 2);
    }

    #[test]
    fn test_registry_serialization_roundtrip() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        registry
            .propose_colony(owner.clone(), "ser".into(), 100, None, 1)
            .unwrap();

        let bytes = registry.to_bytes();
        let restored = ColonyRegistry::from_bytes(&bytes).unwrap();
        assert_eq!(restored.len(), 1);
    }

    #[test]
    fn test_record_serialization_roundtrip() {
        let colony_id = ColonyId::from_seed("test-record");
        let record = ColonyRecord::new(
            colony_id,
            test_address(1),
            ChainParams::colony_default(colony_id.clone(), "test".into()),
            1000,
            10,
            1,
        );

        let bytes = record.to_bytes();
        let restored = ColonyRecord::from_bytes(&bytes).unwrap();
        assert_eq!(restored.colony_id, record.colony_id);
        assert_eq!(restored.escrow_amount, 1000);
    }

    #[test]
    fn test_nonexistent_colony_errors() {
        let mut registry = ColonyRegistry::new();
        let fake_id = ColonyId::from_seed("nonexistent");
        assert!(registry.activate_colony(&fake_id, [0u8; 32], 1).is_err());
        assert!(registry.pause_colony(&fake_id).is_err());
        assert!(registry.get(&fake_id).is_none());
    }

    #[test]
    fn test_custom_params() {
        let mut registry = ColonyRegistry::new();
        let owner = test_address(1);

        let cid = ColonyId::from_seed("custom");
        let custom_params = ChainParams::colony_default(cid.clone(), "custom".into());
        let record = registry
            .propose_colony(owner, "custom".into(), 500, Some(custom_params), 1)
            .unwrap();

        assert_eq!(record.params.committee_size, 3);
        assert_eq!(record.params.name, "custom");
    }
}
