//! Colony checkpointing – periodic security anchors posted by a Colony to the main chain.
//!
//! Each active Colony periodically creates a [`Checkpoint`] containing:
//! - The Colony's current block height
//! - The block hash at that height
//! - A BLS aggregate signature from the Colony's committee validators
//! - The new validator set hash for the upcoming epoch
//!
//! Checkpoints are posted as special transactions on the main chain. The main chain
//! verifies only the BLS aggregate signature — it never executes Colony transactions.
//!
//! This provides:
//! - **Finality anchoring**: Colony progress is verifiable from the main chain
//! - **Validator set rotation**: Checkpoints carry the hash of the next validator set
//! - **Slash evidence**: If two checkpoints at the same height conflict, it's provable
//!   misbehavior (equivocation)

use anyhow::{bail, Result};
use dezon_core::types::{Address, ColonyId};
use serde::{Deserialize, Serialize};
use tracing::info;

// ---------------------------------------------------------------------------
// Checkpoint data
// ---------------------------------------------------------------------------

/// A checkpoint posted by a Colony to the main chain.
///
/// Anchors the Colony's state at a given height with a BLS aggregate signature
/// from the Colony's committee.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    /// The Colony that produced this checkpoint.
    pub colony_id: ColonyId,

    /// The Colony's block height being checkpointed.
    pub colony_height: u64,

    /// The Colony's block hash at `colony_height`.
    pub block_hash: [u8; 32],

    /// BLS aggregate signature from the Colony's committee validators.
    pub aggregate_signature: Vec<u8>,

    /// Number of signers in the aggregate signature.
    pub signer_count: u32,

    /// Hash of the Colony's validator set for the next epoch.
    /// Allows the main chain to track validator set changes without
    /// executing Colony transactions.
    pub next_validator_set_hash: [u8; 32],

    /// The main chain block height at which this checkpoint was posted.
    pub main_chain_height: u64,

    /// Address of the checkpoint submitter (relayer).
    pub submitter: Address,
}

impl Checkpoint {
    /// Create a new checkpoint.
    ///
    /// # Arguments
    /// * `colony_id` - The Colony producing the checkpoint
    /// * `colony_height` - The Colony's block height being anchored
    /// * `block_hash` - The Colony's block hash at that height
    /// * `aggregate_signature` - BLS aggregate signature
    /// * `signer_count` - Number of validators who signed
    /// * `next_validator_set_hash` - Hash of the upcoming validator set
    /// * `main_chain_height` - Main chain height for inclusion
    /// * `submitter` - Address of the relayer submitting the checkpoint
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        colony_id: ColonyId,
        colony_height: u64,
        block_hash: [u8; 32],
        aggregate_signature: Vec<u8>,
        signer_count: u32,
        next_validator_set_hash: [u8; 32],
        main_chain_height: u64,
        submitter: Address,
    ) -> Self {
        Self {
            colony_id,
            colony_height,
            block_hash,
            aggregate_signature,
            signer_count,
            next_validator_set_hash,
            main_chain_height,
            submitter,
        }
    }

    /// Compute the checkpoint hash (for verification and deduplication).
    ///
    /// Hashes over: colony_id || colony_height || block_hash || signer_count
    /// || next_validator_set_hash || main_chain_height
    pub fn compute_hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(self.colony_id.as_bytes());
        hasher.update(self.colony_height.to_le_bytes());
        hasher.update(self.block_hash);
        hasher.update(self.signer_count.to_le_bytes());
        hasher.update(self.next_validator_set_hash);
        hasher.update(self.main_chain_height.to_le_bytes());
        let hash = hasher.finalize();
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Serialize for storage / network transmission.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }

    /// Minimum signer count for a valid checkpoint (2/3 of committee).
    /// In production this would come from ChainParams; here we use a constant.
    pub const MIN_SIGNERS: u32 = 2;
}

// ---------------------------------------------------------------------------
// Checkpoint manager (per-Colony)
// ---------------------------------------------------------------------------

/// Manages checkpoint creation and validation for a single Colony.
///
/// Tracks the latest checkpoint height to ensure monotonic progression
/// and detects equivocation (two checkpoints at the same height with
/// different block hashes).
pub struct CheckpointManager {
    /// The Colony this manager is responsible for.
    colony_id: ColonyId,

    /// The last checkpointed height (to enforce monotonic progression).
    last_checkpoint_height: u64,

    /// Stored checkpoints by colony height (for equivocation detection).
    checkpoints: std::collections::HashMap<u64, Checkpoint>,

    /// Required minimum signer count.
    min_signers: u32,
}

impl CheckpointManager {
    /// Create a new checkpoint manager for a Colony.
    pub fn new(colony_id: ColonyId, min_signers: u32) -> Self {
        Self {
            colony_id,
            last_checkpoint_height: 0,
            checkpoints: std::collections::HashMap::new(),
            min_signers,
        }
    }

    /// Create a new checkpoint manager with default parameters.
    pub fn with_defaults(colony_id: ColonyId) -> Self {
        Self::new(colony_id, Checkpoint::MIN_SIGNERS)
    }

    /// Validate and record a checkpoint.
    ///
    /// Checks:
    /// 1. Checkpoint is for this Colony
    /// 2. Signer count meets the minimum threshold
    /// 3. No equivocation at this height (takes priority over monotonic check)
    /// 4. Height is strictly greater than the last checkpointed height
    pub fn validate_and_record(&mut self, checkpoint: &Checkpoint) -> Result<()> {
        // 1. Correct Colony
        if checkpoint.colony_id != self.colony_id {
            bail!(
                "Checkpoint is for Colony {} but manager handles {}",
                checkpoint.colony_id.short_display(),
                self.colony_id.short_display(),
            );
        }

        // 2. Minimum signers
        if checkpoint.signer_count < self.min_signers {
            bail!(
                "Checkpoint has {} signers but minimum is {}",
                checkpoint.signer_count,
                self.min_signers,
            );
        }

        // 3. Check for equivocation at this height (before monotonic check,
        //    because equivocation is a more severe error)
        if let Some(existing) = self.checkpoints.get(&checkpoint.colony_height) {
            if existing.block_hash != checkpoint.block_hash {
                bail!(
                    "EQUIVOCATION detected at Colony height {}: existing hash {} vs new hash {}",
                    checkpoint.colony_height,
                    hex::encode(&existing.block_hash[..8]),
                    hex::encode(&checkpoint.block_hash[..8]),
                );
            }
            // Same hash is idempotent (re-submission)
            return Ok(());
        }

        // 4. Monotonic height
        if checkpoint.colony_height <= self.last_checkpoint_height {
            bail!(
                "Checkpoint height {} must be greater than last checkpointed height {}",
                checkpoint.colony_height,
                self.last_checkpoint_height,
            );
        }

        // Record the checkpoint
        self.last_checkpoint_height = checkpoint.colony_height;
        self.checkpoints
            .insert(checkpoint.colony_height, checkpoint.clone());

        info!(
            "Checkpoint accepted: colony={}, height={}, signers={}, hash={}",
            self.colony_id.short_display(),
            checkpoint.colony_height,
            checkpoint.signer_count,
            hex::encode(&checkpoint.block_hash[..8]),
        );

        Ok(())
    }

    /// Check for equivocation between two checkpoints at the same height.
    ///
    /// Returns `Some(colony_height)` if equivocation is detected, `None` otherwise.
    pub fn detect_equivocation(checkpoints: &[&Checkpoint]) -> Option<u64> {
        let mut by_height: std::collections::HashMap<u64, Vec<&[u8; 32]>> =
            std::collections::HashMap::new();

        for ck in checkpoints {
            by_height
                .entry(ck.colony_height)
                .or_default()
                .push(&ck.block_hash);
        }

        for (height, hashes) in by_height {
            // Check if any two hashes differ at the same height
            if hashes.len() > 1 && hashes.windows(2).any(|w| w[0] != w[1]) {
                return Some(height);
            }
        }
        None
    }

    /// Get the latest checkpointed height.
    pub fn last_checkpoint_height(&self) -> u64 {
        self.last_checkpoint_height
    }

    /// Get a checkpoint by Colony height.
    pub fn get_checkpoint(&self, height: u64) -> Option<&Checkpoint> {
        self.checkpoints.get(&height)
    }

    /// Get the total number of recorded checkpoints.
    pub fn len(&self) -> usize {
        self.checkpoints.len()
    }

    /// Check if no checkpoints have been recorded.
    pub fn is_empty(&self) -> bool {
        self.checkpoints.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_colony_id(seed: &str) -> ColonyId {
        ColonyId::from_seed(seed)
    }

    fn test_address(i: u8) -> Address {
        let mut addr = [0u8; 20];
        addr[0] = i;
        Address::new(addr)
    }

    fn make_checkpoint(
        colony_id: ColonyId,
        colony_height: u64,
        block_hash: [u8; 32],
        signer_count: u32,
    ) -> Checkpoint {
        Checkpoint::new(
            colony_id,
            colony_height,
            block_hash,
            vec![0u8; 48], // dummy signature
            signer_count,
            [0u8; 32], // dummy validator set hash
            100,       // main chain height
            test_address(1),
        )
    }

    #[test]
    fn test_checkpoint_hash_deterministic() {
        let cid = test_colony_id("hash-test");
        let ck1 = make_checkpoint(cid, 10, [1u8; 32], 3);
        let ck2 = make_checkpoint(cid, 10, [1u8; 32], 3);
        assert_eq!(ck1.compute_hash(), ck2.compute_hash());
    }

    #[test]
    fn test_checkpoint_hash_differs_by_height() {
        let cid = test_colony_id("hash-test2");
        let ck1 = make_checkpoint(cid, 10, [1u8; 32], 3);
        let ck2 = make_checkpoint(cid, 11, [1u8; 32], 3);
        assert_ne!(ck1.compute_hash(), ck2.compute_hash());
    }

    #[test]
    fn test_checkpoint_serialization_roundtrip() {
        let cid = test_colony_id("ser-test");
        let ck = make_checkpoint(cid, 42, [99u8; 32], 5);
        let bytes = ck.to_bytes();
        let restored = Checkpoint::from_bytes(&bytes).unwrap();
        assert_eq!(restored.colony_id, ck.colony_id);
        assert_eq!(restored.colony_height, 42);
        assert_eq!(restored.block_hash, [99u8; 32]);
        assert_eq!(restored.signer_count, 5);
    }

    #[test]
    fn test_validate_basic_checkpoint() {
        let cid = test_colony_id("validate");
        let mut mgr = CheckpointManager::with_defaults(cid);

        let ck = make_checkpoint(cid, 1, [1u8; 32], 3);
        assert!(mgr.validate_and_record(&ck).is_ok());
        assert_eq!(mgr.last_checkpoint_height(), 1);
        assert!(!mgr.is_empty());
    }

    #[test]
    fn test_monotonic_height_enforcement() {
        let cid = test_colony_id("monotonic");
        let mut mgr = CheckpointManager::with_defaults(cid);

        let ck1 = make_checkpoint(cid, 5, [1u8; 32], 3);
        mgr.validate_and_record(&ck1).unwrap();

        // Same height should fail
        let ck2 = make_checkpoint(cid, 5, [2u8; 32], 3);
        assert!(mgr.validate_and_record(&ck2).is_err());

        // Lower height should fail
        let ck3 = make_checkpoint(cid, 3, [3u8; 32], 3);
        assert!(mgr.validate_and_record(&ck3).is_err());

        // Higher height should succeed
        let ck4 = make_checkpoint(cid, 6, [4u8; 32], 3);
        assert!(mgr.validate_and_record(&ck4).is_ok());
    }

    #[test]
    fn test_wrong_colony_rejected() {
        let cid1 = test_colony_id("colony-a");
        let cid2 = test_colony_id("colony-b");
        let mut mgr = CheckpointManager::with_defaults(cid1);

        let ck = make_checkpoint(cid2, 1, [1u8; 32], 3);
        assert!(mgr.validate_and_record(&ck).is_err());
    }

    #[test]
    fn test_insufficient_signers_rejected() {
        let cid = test_colony_id("signers");
        let mut mgr = CheckpointManager::new(cid, 3); // require 3 signers

        let ck = make_checkpoint(cid, 1, [1u8; 32], 2); // only 2 signers
        assert!(mgr.validate_and_record(&ck).is_err());
    }

    #[test]
    fn test_idempotent_same_hash() {
        let cid = test_colony_id("idempotent");
        let mut mgr = CheckpointManager::with_defaults(cid);

        let ck1 = make_checkpoint(cid, 10, [42u8; 32], 3);
        assert!(mgr.validate_and_record(&ck1).is_ok());

        // Re-submission with same block_hash at same height — accepted as idempotent
        let ck2 = make_checkpoint(cid, 10, [42u8; 32], 3);
        assert!(mgr.validate_and_record(&ck2).is_ok());
    }

    #[test]
    fn test_equivocation_detection() {
        let cid = test_colony_id("equivocate");
        let mut mgr = CheckpointManager::with_defaults(cid);

        // Manually insert conflicting checkpoints at the same height
        let ck1 = make_checkpoint(cid, 10, [1u8; 32], 3);
        let ck2 = make_checkpoint(cid, 10, [2u8; 32], 3);

        mgr.checkpoints.insert(10, ck1);
        mgr.last_checkpoint_height = 10;

        // Trying to record a conflicting checkpoint should detect equivocation
        let result = mgr.validate_and_record(&ck2);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("EQUIVOCATION"));
    }

    #[test]
    fn test_detect_equivocation_static() {
        let cid = test_colony_id("static-equiv");
        let ck1 = make_checkpoint(cid, 5, [1u8; 32], 3);
        let ck2 = make_checkpoint(cid, 5, [2u8; 32], 3);
        let ck3 = make_checkpoint(cid, 10, [3u8; 32], 3);

        // Same height, same hash — no equivocation
        assert!(CheckpointManager::detect_equivocation(&[&ck1, &ck1]).is_none());

        // Same height, different hash — equivocation!
        assert_eq!(
            CheckpointManager::detect_equivocation(&[&ck1, &ck2]),
            Some(5),
        );

        // Different heights — no equivocation
        assert!(CheckpointManager::detect_equivocation(&[&ck1, &ck3]).is_none());

        // All three — equivocation at height 5
        assert_eq!(
            CheckpointManager::detect_equivocation(&[&ck1, &ck2, &ck3]),
            Some(5),
        );
    }

    #[test]
    fn test_get_checkpoint() {
        let cid = test_colony_id("get-ckpt");
        let mut mgr = CheckpointManager::with_defaults(cid);

        assert!(mgr.get_checkpoint(1).is_none());

        let ck = make_checkpoint(cid, 1, [1u8; 32], 3);
        mgr.validate_and_record(&ck).unwrap();

        let retrieved = mgr.get_checkpoint(1).unwrap();
        assert_eq!(retrieved.colony_height, 1);
    }
}
