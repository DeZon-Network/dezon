//! Batch block production for Colonies.
//!
//! Colony nodes collect IoT transactions and aggregate them into **Batch Blocks**
//! when a trigger fires:
//! - **Size trigger**: `pending_txs.len() >= batch_size` (default 1000)
//! - **Interval trigger**: `now - last_batch_time >= batch_interval_secs` (default 30 min)
//!
//! Each [`BatchBlock`] contains:
//! - The list of transactions (or their Merkle root for compactness)
//! - A state root / aggregate stats produced by the consensus script
//! - Batch metadata (start/end height, timestamp, colony_id)
//! - A hash of the entire batch
//!
//! Batch blocks are persisted locally and proposed as normal blocks in the
//! Colony's local chain.

use anyhow::{bail, Result};
use dezon_core::types::{ColonyId, Hash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use tracing::info;

use crate::consensus_script::ConsensusScript;
use crate::iot_tx::IotTransaction;

// ---------------------------------------------------------------------------
// Batch block
// ---------------------------------------------------------------------------

/// A batch of aggregated IoT transactions produced by a Colony.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchBlock {
    /// The Colony that produced this batch.
    pub colony_id: ColonyId,

    /// SHA-256 hash of the entire batch (for integrity / mainnet anchoring).
    pub batch_hash: Hash,

    /// Colony block height at the start of this batch.
    pub start_height: u64,

    /// Colony block height at the end of this batch (inclusive).
    pub end_height: u64,

    /// The transactions included in this batch.
    pub transactions: Vec<IotTransaction>,

    /// Merkle root of all transaction hashes.
    pub transactions_merkle_root: Hash,

    /// Colony state root after applying this batch (produced by consensus script).
    pub state_root: Hash,

    /// Aggregate statistics from the consensus script (e.g., tx count, sensor summaries).
    #[serde(default)]
    pub aggregate_stats: serde_json::Value,

    /// Unix timestamp when the batch was produced.
    pub timestamp: u64,

    /// Node ID of the batch producer.
    pub producer: String,

    /// Batch sequence number (0-indexed, incremented per batch).
    pub batch_number: u64,
}

impl BatchBlock {
    /// Compute the Merkle root of a list of transaction hashes.
    ///
    /// Uses a simple binary tree hashing scheme. For a single transaction,
    /// returns its hash directly.
    pub fn compute_merkle_root(tx_hashes: &[Hash]) -> Hash {
        if tx_hashes.is_empty() {
            return [0u8; 32];
        }
        if tx_hashes.len() == 1 {
            return tx_hashes[0];
        }

        let mut layer: Vec<Hash> = tx_hashes.to_vec();
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            let mut i = 0;
            while i < layer.len() {
                let left = layer[i];
                let right = if i + 1 < layer.len() {
                    layer[i + 1]
                } else {
                    // Duplicate the last node if odd (standard Merkle tree practice)
                    layer[i]
                };
                let mut hasher = Sha256::new();
                hasher.update(left);
                hasher.update(right);
                let result = hasher.finalize();
                let mut combined = [0u8; 32];
                combined.copy_from_slice(&result);
                next.push(combined);
                i += 2;
            }
            layer = next;
        }
        layer[0]
    }

    /// Compute the batch hash from all constituent fields.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_batch_hash(
        colony_id: &ColonyId,
        batch_number: u64,
        start_height: u64,
        end_height: u64,
        merkle_root: &Hash,
        state_root: &Hash,
        timestamp: u64,
        producer: &str,
    ) -> Hash {
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_BATCH:");
        hasher.update(colony_id.as_bytes());
        hasher.update(batch_number.to_le_bytes());
        hasher.update(start_height.to_le_bytes());
        hasher.update(end_height.to_le_bytes());
        hasher.update(merkle_root);
        hasher.update(state_root);
        hasher.update(timestamp.to_le_bytes());
        hasher.update(producer.as_bytes());
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Serialize for storage (JSON, since aggregate_stats is serde_json::Value).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Deserialize from bytes (JSON).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Number of transactions in this batch.
    pub fn tx_count(&self) -> usize {
        self.transactions.len()
    }
}

// ---------------------------------------------------------------------------
// Batch manager
// ---------------------------------------------------------------------------

/// Manages batch production for a single Colony.
///
/// Collects incoming transactions, triggers batch production based on
/// size or interval thresholds, and stores produced batches.
pub struct BatchManager {
    /// The Colony this manager belongs to.
    colony_id: ColonyId,

    /// Batch size trigger (number of pending transactions).
    batch_size: u32,

    /// Batch interval trigger (seconds between batches).
    batch_interval_secs: u64,

    /// Pending transactions awaiting batch inclusion.
    pending_txs: Vec<IotTransaction>,

    /// Current Colony block height.
    current_height: u64,

    /// Timestamp of the last batch production.
    last_batch_time: u64,

    /// Total number of batches produced.
    batch_count: u64,

    /// Stored batches, keyed by batch_number.
    batches: HashMap<u64, BatchBlock>,

    /// Colony state (mutated by the consensus script on each batch).
    state: serde_json::Value,

    /// The consensus script engine.
    consensus: Box<dyn ConsensusScript>,
}

impl BatchManager {
    /// Create a new batch manager.
    pub fn new(
        colony_id: ColonyId,
        batch_size: u32,
        batch_interval_secs: u64,
        consensus: Box<dyn ConsensusScript>,
    ) -> Self {
        Self {
            colony_id,
            batch_size,
            batch_interval_secs,
            pending_txs: Vec::new(),
            current_height: 0,
            last_batch_time: 0,
            batch_count: 0,
            batches: HashMap::new(),
            state: serde_json::json!({}),
            consensus,
        }
    }

    /// Get the current Colony state.
    pub fn state(&self) -> &serde_json::Value {
        &self.state
    }

    /// Get the number of pending transactions.
    pub fn pending_count(&self) -> usize {
        self.pending_txs.len()
    }

    /// Get the total number of batches produced.
    pub fn batch_count(&self) -> u64 {
        self.batch_count
    }

    /// Get the current block height.
    pub fn current_height(&self) -> u64 {
        self.current_height
    }

    /// Submit a transaction for batch inclusion.
    ///
    /// The transaction is first validated by the consensus script. If rejected,
    /// returns `Ok(false)` without adding it to the pending pool.
    pub fn submit_tx(&mut self, tx: IotTransaction) -> Result<bool> {
        let accepted = self.consensus.validate_tx(&tx)?;
        if !accepted {
            return Ok(false);
        }
        self.pending_txs.push(tx);
        Ok(true)
    }

    /// Check if a batch should be produced based on current triggers.
    ///
    /// Returns true if either:
    /// - The pending pool has reached `batch_size`, or
    /// - The interval has elapsed since the last batch AND there are pending txs.
    pub fn should_produce_batch(&self, now: u64) -> bool {
        // Size trigger
        if self.pending_txs.len() >= self.batch_size as usize {
            return true;
        }
        // Interval trigger (only if there are pending txs)
        if !self.pending_txs.is_empty() && self.last_batch_time > 0 {
            let elapsed = now.saturating_sub(self.last_batch_time);
            if elapsed >= self.batch_interval_secs {
                return true;
            }
        }
        // Interval trigger for first batch (last_batch_time == 0)
        if !self.pending_txs.is_empty() && self.last_batch_time == 0 && now > 0 {
            // Use the first pending tx's timestamp as the reference
            if let Some(first) = self.pending_txs.first() {
                let elapsed = now.saturating_sub(first.timestamp);
                if elapsed >= self.batch_interval_secs {
                    return true;
                }
            }
        }
        false
    }

    /// Produce a batch block from pending transactions.
    ///
    /// This method:
    /// 1. Computes the Merkle root of all pending transaction hashes.
    /// 2. Applies the consensus script's `apply_state` to update Colony state.
    /// 3. Computes the state root and batch hash.
    /// 4. Stores the batch and clears the pending pool.
    ///
    /// Returns the produced [`BatchBlock`].
    pub fn produce_batch(&mut self, now: u64, producer: String) -> Result<BatchBlock> {
        if self.pending_txs.is_empty() {
            bail!("Cannot produce batch: no pending transactions");
        }

        let batch_number = self.batch_count;
        let start_height = self.current_height;
        let tx_count = self.pending_txs.len() as u64;
        let end_height = start_height + tx_count;

        // Compute Merkle root
        let tx_hashes: Vec<Hash> = self.pending_txs.iter().map(|t| t.hash).collect();
        let merkle_root = BatchBlock::compute_merkle_root(&tx_hashes);

        // Apply consensus state transition
        let txs_snapshot = self.pending_txs.clone();
        self.consensus.apply_state(&mut self.state, &txs_snapshot)?;

        // Compute state root (hash of the serialized state)
        let state_bytes = serde_json::to_vec(&self.state).unwrap_or_default();
        let mut state_hasher = Sha256::new();
        state_hasher.update(&state_bytes);
        let state_result = state_hasher.finalize();
        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&state_result);

        // Compute batch hash
        let batch_hash = BatchBlock::compute_batch_hash(
            &self.colony_id,
            batch_number,
            start_height,
            end_height,
            &merkle_root,
            &state_root,
            now,
            &producer,
        );

        let aggregate_stats = self.state.clone();

        let batch = BatchBlock {
            colony_id: self.colony_id,
            batch_hash,
            start_height,
            end_height,
            transactions: std::mem::take(&mut self.pending_txs),
            transactions_merkle_root: merkle_root,
            state_root,
            aggregate_stats,
            timestamp: now,
            producer,
            batch_number,
        };

        // Update internal state
        self.current_height = end_height;
        self.last_batch_time = now;
        self.batch_count += 1;

        info!(
            "Batch produced: colony={}, number={}, txs={}, start={}, end={}",
            self.colony_id.short_display(),
            batch_number,
            tx_count,
            start_height,
            end_height,
        );

        self.batches.insert(batch_number, batch.clone());
        Ok(batch)
    }

    /// Force-produce a batch regardless of triggers (e.g., on Colony termination).
    pub fn force_produce(&mut self, now: u64, producer: String) -> Result<Option<BatchBlock>> {
        if self.pending_txs.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.produce_batch(now, producer)?))
    }

    /// Retrieve a batch by batch number.
    pub fn get_batch(&self, batch_number: u64) -> Option<&BatchBlock> {
        self.batches.get(&batch_number)
    }

    /// Get all produced batches.
    pub fn batches(&self) -> Vec<&BatchBlock> {
        let mut result: Vec<&BatchBlock> = self.batches.values().collect();
        result.sort_by_key(|b| b.batch_number);
        result
    }

    /// Select the producer for the next batch using the consensus script.
    pub fn select_producer(&self, round: u64, members: &[String]) -> Result<String> {
        self.consensus.select_producer(round, members)
    }

    /// Update batch parameters (e.g., when Colony config changes).
    pub fn update_params(&mut self, batch_size: u32, batch_interval_secs: u64) {
        self.batch_size = batch_size;
        self.batch_interval_secs = batch_interval_secs;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_script::RoundRobinConsensus;

    fn make_tx(sender: &str, nonce: u64) -> IotTransaction {
        IotTransaction::new(
            sender.to_string(),
            serde_json::json!({"temp": 20.0 + nonce as f64}),
            nonce,
            1000 + nonce,
        )
    }

    fn make_manager(batch_size: u32, interval: u64) -> BatchManager {
        BatchManager::new(
            ColonyId::from_seed("batch-test"),
            batch_size,
            interval,
            Box::new(RoundRobinConsensus::new()),
        )
    }

    #[test]
    fn test_submit_tx() {
        let mut mgr = make_manager(100, 60);
        assert_eq!(mgr.pending_count(), 0);

        let accepted = mgr.submit_tx(make_tx("d1", 1)).unwrap();
        assert!(accepted);
        assert_eq!(mgr.pending_count(), 1);
    }

    #[test]
    fn test_submit_rejected_tx() {
        let mut mgr = make_manager(100, 60);
        let tx = IotTransaction::new(
            "d1".to_string(),
            serde_json::Value::Null, // Null data is rejected by RoundRobin
            1,
            100,
        );
        let accepted = mgr.submit_tx(tx).unwrap();
        assert!(!accepted);
        assert_eq!(mgr.pending_count(), 0);
    }

    #[test]
    fn test_size_trigger() {
        let mut mgr = make_manager(3, 9999); // large interval so only size triggers

        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        assert!(!mgr.should_produce_batch(100));

        mgr.submit_tx(make_tx("d2", 2)).unwrap();
        assert!(!mgr.should_produce_batch(100));

        mgr.submit_tx(make_tx("d3", 3)).unwrap();
        assert!(mgr.should_produce_batch(100)); // 3 == batch_size
    }

    #[test]
    fn test_interval_trigger() {
        let mut mgr = make_manager(9999, 60); // large size so only interval triggers

        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        // Need to set last_batch_time via producing first batch... test the first-batch path
        // last_batch_time == 0, use first tx timestamp (1001) as reference
        assert!(!mgr.should_produce_batch(1001)); // elapsed 0
        assert!(!mgr.should_produce_batch(1060)); // elapsed 59 < 60
        assert!(mgr.should_produce_batch(1061)); // elapsed 60 >= 60
    }

    #[test]
    fn test_interval_after_first_batch() {
        let mut mgr = make_manager(2, 60);

        // Produce first batch
        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        mgr.submit_tx(make_tx("d2", 2)).unwrap();
        let batch1 = mgr.produce_batch(1000, "node-a".to_string()).unwrap();
        assert_eq!(batch1.tx_count(), 2);
        assert_eq!(mgr.batch_count(), 1);
        assert_eq!(mgr.last_batch_time, 1000);

        // Submit one more tx
        mgr.submit_tx(make_tx("d3", 3)).unwrap();
        // Not enough time has passed
        assert!(!mgr.should_produce_batch(1059));
        // Enough time
        assert!(mgr.should_produce_batch(1060));
    }

    #[test]
    fn test_no_batch_when_empty() {
        let mgr = make_manager(1, 1);
        // No pending txs → no batch
        assert!(!mgr.should_produce_batch(999999));
    }

    #[test]
    fn test_produce_batch() {
        let mut mgr = make_manager(3, 9999);

        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        mgr.submit_tx(make_tx("d2", 2)).unwrap();
        mgr.submit_tx(make_tx("d3", 3)).unwrap();

        let batch = mgr.produce_batch(5000, "node-a".to_string()).unwrap();

        assert_eq!(batch.batch_number, 0);
        assert_eq!(batch.tx_count(), 3);
        assert_eq!(batch.start_height, 0);
        assert_eq!(batch.end_height, 3);
        assert_eq!(batch.timestamp, 5000);
        assert_eq!(batch.producer, "node-a");
        assert_ne!(batch.batch_hash, [0u8; 32]);
        assert_ne!(batch.transactions_merkle_root, [0u8; 32]);
        assert_ne!(batch.state_root, [0u8; 32]);

        // Pending pool should be cleared
        assert_eq!(mgr.pending_count(), 0);
        assert_eq!(mgr.batch_count(), 1);
        assert_eq!(mgr.current_height(), 3);
    }

    #[test]
    fn test_produce_batch_empty_errors() {
        let mut mgr = make_manager(1, 1);
        assert!(mgr.produce_batch(100, "node-a".to_string()).is_err());
    }

    #[test]
    fn test_multiple_batches() {
        let mut mgr = make_manager(2, 9999);

        // Batch 0
        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        mgr.submit_tx(make_tx("d2", 2)).unwrap();
        let b0 = mgr.produce_batch(1000, "node-a".to_string()).unwrap();
        assert_eq!(b0.batch_number, 0);
        assert_eq!(b0.start_height, 0);
        assert_eq!(b0.end_height, 2);

        // Batch 1
        mgr.submit_tx(make_tx("d3", 3)).unwrap();
        mgr.submit_tx(make_tx("d4", 4)).unwrap();
        let b1 = mgr.produce_batch(2000, "node-b".to_string()).unwrap();
        assert_eq!(b1.batch_number, 1);
        assert_eq!(b1.start_height, 2);
        assert_eq!(b1.end_height, 4);

        assert_eq!(mgr.batch_count(), 2);
        assert_eq!(mgr.current_height(), 4);
    }

    #[test]
    fn test_get_batch() {
        let mut mgr = make_manager(1, 9999);

        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        mgr.produce_batch(1000, "node-a".to_string()).unwrap();

        assert!(mgr.get_batch(0).is_some());
        assert!(mgr.get_batch(999).is_none());

        let batch = mgr.get_batch(0).unwrap();
        assert_eq!(batch.tx_count(), 1);
    }

    #[test]
    fn test_batches_list_sorted() {
        let mut mgr = make_manager(1, 9999);

        for i in 0..5 {
            mgr.submit_tx(make_tx("d", i + 1)).unwrap();
            mgr.produce_batch(1000 + i * 100, "node-a".to_string())
                .unwrap();
        }

        let batches = mgr.batches();
        assert_eq!(batches.len(), 5);
        for (i, b) in batches.iter().enumerate() {
            assert_eq!(b.batch_number, i as u64);
        }
    }

    #[test]
    fn test_force_produce() {
        let mut mgr = make_manager(100, 9999);

        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        mgr.submit_tx(make_tx("d2", 2)).unwrap();

        // Force produce even though triggers aren't met
        let batch = mgr.force_produce(5000, "node-a".to_string()).unwrap();
        assert!(batch.is_some());
        assert_eq!(batch.unwrap().tx_count(), 2);

        // Force produce with no pending → None
        let result = mgr.force_produce(6000, "node-a".to_string()).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_state_updates_after_batch() {
        let mut mgr = make_manager(2, 9999);

        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        mgr.submit_tx(make_tx("d1", 2)).unwrap();

        let initial_state = mgr.state().clone();
        assert!(
            initial_state.as_object().is_none() || initial_state.as_object().unwrap().is_empty()
        );

        mgr.produce_batch(1000, "node-a".to_string()).unwrap();

        // RoundRobin tracks tx_count
        let state = mgr.state();
        assert_eq!(state["tx_count"], 2);
        assert_eq!(state["senders"]["d1"], 2);
    }

    #[test]
    fn test_update_params() {
        let mut mgr = make_manager(100, 60);
        mgr.update_params(50, 30);
        // No direct getter, so verify via behavior
        mgr.submit_tx(make_tx("d", 1)).unwrap();
        // With batch_size=50, 1 tx is not enough for the size trigger.
        // For the interval trigger (30s), check right after the tx timestamp (1001)
        // so the interval hasn't elapsed yet.
        assert!(!mgr.should_produce_batch(1010)); // 1010 - 1001 = 9 < 30
    }

    #[test]
    fn test_merkle_root_empty() {
        assert_eq!(BatchBlock::compute_merkle_root(&[]), [0u8; 32]);
    }

    #[test]
    fn test_merkle_root_single() {
        let h = [1u8; 32];
        assert_eq!(BatchBlock::compute_merkle_root(&[h]), h);
    }

    #[test]
    fn test_merkle_root_multiple() {
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let root = BatchBlock::compute_merkle_root(&[h1, h2]);

        // Should be hash(h1 || h2)
        let mut hasher = Sha256::new();
        hasher.update(h1);
        hasher.update(h2);
        let expected = hasher.finalize();

        assert_eq!(&root[..], &expected[..]);
    }

    #[test]
    fn test_merkle_root_odd_count() {
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let h3 = [3u8; 32];
        let root = BatchBlock::compute_merkle_root(&[h1, h2, h3]);

        // Layer 0: hash(h1||h2), hash(h3||h3)
        let mut hasher = Sha256::new();
        hasher.update(h1);
        hasher.update(h2);
        let mut l1a = [0u8; 32];
        l1a.copy_from_slice(&hasher.finalize());

        let mut hasher = Sha256::new();
        hasher.update(h3);
        hasher.update(h3);
        let mut l1b = [0u8; 32];
        l1b.copy_from_slice(&hasher.finalize());

        // Layer 1: hash(l1a || l1b)
        let mut hasher = Sha256::new();
        hasher.update(l1a);
        hasher.update(l1b);
        let expected = hasher.finalize();

        assert_eq!(&root[..], &expected[..]);
    }

    #[test]
    fn test_batch_serialization_roundtrip() {
        let mut mgr = make_manager(1, 9999);
        mgr.submit_tx(make_tx("d1", 1)).unwrap();
        let batch = mgr.produce_batch(1000, "node-a".to_string()).unwrap();

        let bytes = batch.to_bytes();
        let restored = BatchBlock::from_bytes(&bytes).unwrap();

        assert_eq!(restored.batch_hash, batch.batch_hash);
        assert_eq!(restored.batch_number, batch.batch_number);
        assert_eq!(restored.tx_count(), batch.tx_count());
        assert_eq!(restored.producer, batch.producer);
    }

    #[test]
    fn test_select_producer() {
        let mgr = make_manager(100, 60);
        let members = vec!["a".to_string(), "b".to_string()];
        assert_eq!(mgr.select_producer(0, &members).unwrap(), "a");
        assert_eq!(mgr.select_producer(1, &members).unwrap(), "b");
    }
}
