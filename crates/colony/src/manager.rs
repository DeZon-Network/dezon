//! Colony manager — the facade tying all Colony subsystems together.
//!
//! [`ColonyManager`] is the primary entry point for Colony-side operations.
//! It composes:
//! - [`ColonyRecord`] — identity and lifecycle state
//! - [`ColonyConfig`] — shared configuration (YAML, distributed to nodes)
//! - [`NodeManager`] — node membership and join/leave
//! - [`BatchManager`] — batch block production
//! - [`IotEncoder`] — AES-256-GCM encoding for IoT data
//! - [`ConsensusScript`] — custom consensus engine (Lua or round-robin)
//!
//! ## Typical lifecycle
//!
//! 1. Mainnet staking succeeds → [`ColonyManager::create`] is called with the
//!    staker's address and a colony_id.
//! 2. The Colony starts in `Pending` state. The owner calls [`activate`](Self::activate).
//! 3. Nodes join via [`join`](Self::join). Allowlisted nodes auto-approve;
//!    others await owner approval.
//! 4. Devices submit IoT transactions via [`submit_iot_tx`](Self::submit_iot_tx).
//! 5. Batches are produced via [`produce_batch_if_ready`](Self::produce_batch_if_ready).
//! 6. The owner can pause, resume, or terminate the Colony.

use anyhow::{bail, Result};
use dezon_core::types::{Address, ColonyId};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::{info, warn};

use crate::batch::{BatchBlock, BatchManager};
use crate::config::ColonyConfig;
use crate::consensus_script::create_consensus;
use crate::encoding::IotEncoder;
use crate::iot_tx::IotTransaction;
use crate::node_manager::{JoinRequest, NodeManager, NodeMember};
use crate::registry::{ColonyRecord, ColonyState};

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

/// Serializable snapshot of a Colony manager's state for persistence.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColonyStateSnapshot {
    /// The Colony record (identity + lifecycle).
    pub record: ColonyRecord,
    /// The Colony configuration.
    pub config: ColonyConfig,
    /// The current batch state ( Colony state JSON).
    pub batch_state: serde_json::Value,
    /// Current block height.
    pub current_height: u64,
    /// Total batches produced.
    pub batch_count: u64,
    /// Last batch timestamp.
    pub last_batch_time: u64,
}

// ---------------------------------------------------------------------------
// Colony manager
// ---------------------------------------------------------------------------

/// The Colony manager — composes all subsystems into a single facade.
pub struct ColonyManager {
    /// Identity and lifecycle state.
    record: ColonyRecord,

    /// Colony configuration (shared across nodes).
    config: ColonyConfig,

    /// Node membership management.
    nodes: NodeManager,

    /// Batch/block production.
    batch_manager: BatchManager,

    /// IoT data encoder.
    encoder: IotEncoder,

    /// Flag indicating whether the manager is active (mutable operations allowed).
    active: bool,
}

impl ColonyManager {
    /// Create a new Colony manager.
    ///
    /// This is called by the mainnet staking trigger (or directly for testing)
    /// when a new Colony is launched.
    ///
    /// The Colony starts in `Pending` state. Call [`activate`](Self::activate)
    /// to transition to `Active`.
    pub fn create(record: ColonyRecord, config: ColonyConfig) -> Result<Self> {
        let consensus = create_consensus(&config.consensus_script)?;
        let encoder = IotEncoder::from_base64_keys(&config.encoding_keys).unwrap_or_else(|e| {
            warn!(
                "Colony {} created without valid encoding keys: {}",
                record.colony_id.short_display(),
                e
            );
            IotEncoder::new()
        });

        let nodes = NodeManager::new(record.colony_id, record.owner, config.allowed_nodes.clone());

        let batch_manager = BatchManager::new(
            record.colony_id,
            config.batch_size,
            config.batch_interval_secs,
            consensus,
        );

        info!(
            "Colony manager created: id={}, name={}",
            record.colony_id.short_display(),
            config.name
        );

        Ok(Self {
            record,
            config,
            nodes,
            batch_manager,
            encoder,
            active: false,
        })
    }

    // -- Lifecycle methods ---------------------------------------------------

    /// Activate the Colony (transition Pending → Active).
    pub fn activate(&mut self, genesis_hash: [u8; 32], height: u64) -> Result<()> {
        let prev_state = self.record.state.clone();
        crate::registry::validate_transition(&prev_state, &ColonyState::Active)?;
        self.record.state = ColonyState::Active;
        self.record.genesis_hash = Some(genesis_hash);
        self.record.activated_at = Some(height);
        self.active = true;
        info!(
            "Colony activated: id={}, prev_state={}",
            self.record.colony_id.short_display(),
            prev_state
        );
        Ok(())
    }

    /// Pause the Colony (transition Active → Paused).
    pub fn pause(&mut self) -> Result<()> {
        crate::registry::validate_transition(&self.record.state, &ColonyState::Paused)?;
        self.record.state = ColonyState::Paused;
        self.active = false;
        info!(
            "Colony paused: id={}",
            self.record.colony_id.short_display()
        );
        Ok(())
    }

    /// Resume the Colony (transition Paused → Active).
    pub fn resume(&mut self) -> Result<()> {
        crate::registry::validate_transition(&self.record.state, &ColonyState::Active)?;
        self.record.state = ColonyState::Active;
        self.active = true;
        info!(
            "Colony resumed: id={}",
            self.record.colony_id.short_display()
        );
        Ok(())
    }

    /// Terminate the Colony (transition to Terminated).
    pub fn terminate(&mut self, reason: Option<String>) -> Result<()> {
        // Force-produce any pending batch before terminating
        if !self.batch_manager.pending_count() == 0 {
            warn!(
                "Colony {} terminating with {} pending transactions",
                self.record.colony_id.short_display(),
                self.batch_manager.pending_count()
            );
        }
        crate::registry::validate_transition(&self.record.state, &ColonyState::Terminated)?;
        self.record.state = ColonyState::Terminated;
        self.record.termination_reason = reason;
        self.active = false;
        info!(
            "Colony terminated: id={}",
            self.record.colony_id.short_display()
        );
        Ok(())
    }

    /// Check if the Colony is active.
    pub fn is_active(&self) -> bool {
        self.active
    }

    // -- Node management -----------------------------------------------------

    /// Process a node join request.
    pub fn join(&mut self, request: JoinRequest) -> Result<NodeMember> {
        if !self.is_active() {
            bail!(
                "Cannot join: Colony is not active (state: {})",
                self.record.state
            );
        }
        self.nodes.request_join(request)
    }

    /// Owner approves a pending join request.
    pub fn approve_join(
        &mut self,
        node_id: &str,
        approver: &Address,
        now: u64,
    ) -> Result<NodeMember> {
        self.nodes.approve_join(node_id, approver, now)
    }

    /// Owner rejects a pending join request.
    pub fn reject_join(&mut self, node_id: &str, owner: &Address) -> Result<()> {
        self.nodes.reject_join(node_id, owner)
    }

    /// Owner removes an active member.
    pub fn remove_node(&mut self, node_id: &str, owner: &Address) -> Result<()> {
        self.nodes.remove_node(node_id, owner)
    }

    /// Get all active member node IDs.
    pub fn active_node_ids(&self) -> Vec<String> {
        self.nodes.active_node_ids()
    }

    /// Get the count of active nodes.
    pub fn active_node_count(&self) -> usize {
        self.nodes.active_count()
    }

    /// Get a reference to the node manager.
    pub fn nodes(&self) -> &NodeManager {
        &self.nodes
    }

    // -- IoT transaction handling -------------------------------------------

    /// Submit an IoT transaction.
    ///
    /// If encoding keys are configured and the transaction has no encoded data,
    /// this method will encode the data before passing it to the batch manager.
    pub fn submit_iot_tx(&mut self, mut tx: IotTransaction, key_id: Option<&str>) -> Result<bool> {
        if !self.is_active() {
            bail!(
                "Cannot submit tx: Colony is not active (state: {})",
                self.record.state
            );
        }

        // Encode data if a key is specified and encoding isn't already done
        if let Some(kid) = key_id {
            if tx.encoded_data.is_none() && self.encoder.has_key(kid) {
                let encoded = self.encoder.encrypt_json(kid, &tx.data)?;
                tx.set_encoded(encoded);
            }
        }

        self.batch_manager.submit_tx(tx)
    }

    /// Submit an IoT transaction from raw data (convenience method).
    pub fn submit_iot_data(
        &mut self,
        sender: String,
        data: serde_json::Value,
        nonce: u64,
        timestamp: u64,
        key_id: Option<&str>,
    ) -> Result<bool> {
        let tx = IotTransaction::new(sender, data, nonce, timestamp);
        self.submit_iot_tx(tx, key_id)
    }

    /// Check if a batch should be produced.
    pub fn should_produce_batch(&self, now: u64) -> bool {
        self.batch_manager.should_produce_batch(now)
    }

    /// Produce a batch if a trigger is met.
    ///
    /// Returns `Some(batch)` if a batch was produced, `None` if no trigger fired.
    pub fn produce_batch_if_ready(&mut self, now: u64) -> Result<Option<BatchBlock>> {
        if !self.is_active() {
            return Ok(None);
        }
        if !self.should_produce_batch(now) {
            return Ok(None);
        }

        // Select the producer using round-robin over active members
        let members = self.active_node_ids();
        if members.is_empty() {
            bail!("Cannot produce batch: no active members");
        }
        let round = self.batch_manager.batch_count();
        let producer = self.batch_manager.select_producer(round, &members)?;

        let batch = self.batch_manager.produce_batch(now, producer)?;
        Ok(Some(batch))
    }

    /// Force-produce a batch regardless of triggers (e.g., on shutdown).
    pub fn force_produce_batch(&mut self, now: u64) -> Result<Option<BatchBlock>> {
        let members = self.active_node_ids();
        if members.is_empty() {
            // If no members, use the owner as producer
            return self
                .batch_manager
                .force_produce(now, self.record.owner.to_hex());
        }
        let round = self.batch_manager.batch_count();
        let producer = self.batch_manager.select_producer(round, &members)?;
        self.batch_manager.force_produce(now, producer)
    }

    // -- Config management ---------------------------------------------------

    /// Update the Colony configuration.
    ///
    /// Only the owner can update the config. The config version is bumped.
    pub fn update_config(&mut self, owner: &Address, mut new_config: ColonyConfig) -> Result<()> {
        if owner != &self.record.owner {
            bail!("Only the Colony owner can update the config");
        }

        // Preserve the colony_id (it cannot change)
        new_config.colony_id = self.record.colony_id;
        new_config.bump_version();

        // Update the encoder if keys changed
        if new_config.encoding_keys != self.config.encoding_keys {
            self.encoder =
                IotEncoder::from_base64_keys(&new_config.encoding_keys).unwrap_or_else(|e| {
                    warn!("Failed to update encoding keys: {}", e);
                    IotEncoder::new()
                });
        }

        // Update the node manager's allowlist
        self.nodes
            .set_allowed_nodes(new_config.allowed_nodes.clone());

        // Update batch params
        self.batch_manager
            .update_params(new_config.batch_size, new_config.batch_interval_secs);

        self.config = new_config;
        info!(
            "Colony config updated: id={}, version={}",
            self.record.colony_id.short_display(),
            self.config.version
        );
        Ok(())
    }

    /// Get a reference to the config.
    pub fn config(&self) -> &ColonyConfig {
        &self.config
    }

    /// Get a reference to the record.
    pub fn record(&self) -> &ColonyRecord {
        &self.record
    }

    /// Get a reference to the encoder.
    pub fn encoder(&self) -> &IotEncoder {
        &self.encoder
    }

    /// Get the Colony ID.
    pub fn colony_id(&self) -> &ColonyId {
        &self.record.colony_id
    }

    /// Get the pending transaction count.
    pub fn pending_tx_count(&self) -> usize {
        self.batch_manager.pending_count()
    }

    /// Get the batch count.
    pub fn batch_count(&self) -> u64 {
        self.batch_manager.batch_count()
    }

    /// Get a batch by number.
    pub fn get_batch(&self, batch_number: u64) -> Option<&BatchBlock> {
        self.batch_manager.get_batch(batch_number)
    }

    /// Get all batches.
    pub fn batches(&self) -> Vec<&BatchBlock> {
        self.batch_manager.batches()
    }

    // -- Persistence ---------------------------------------------------------

    /// Save the Colony state to a directory.
    ///
    /// Writes:
    /// - `config.yaml` — the Colony configuration
    /// - `state.bin` — the binary state snapshot
    pub fn save_to_dir(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;

        // Save config as YAML
        let config_path = dir.join("config.yaml");
        self.config.save_to_file(&config_path)?;

        // Save state snapshot (JSON, since it contains serde_json::Value)
        let snapshot = ColonyStateSnapshot {
            record: self.record.clone(),
            config: self.config.clone(),
            batch_state: self.batch_manager.state().clone(),
            current_height: self.batch_manager.current_height(),
            batch_count: self.batch_manager.batch_count(),
            last_batch_time: 0, // TODO: expose last_batch_time from BatchManager
        };
        let state_path = dir.join("state.json");
        let state_bytes = serde_json::to_vec(&snapshot)?;
        std::fs::write(state_path, state_bytes)?;

        info!(
            "Colony state saved: id={}, dir={:?}",
            self.record.colony_id.short_display(),
            dir
        );
        Ok(())
    }

    /// Load a Colony manager from a directory.
    ///
    /// Reads `config.yaml` and `state.bin` produced by [`save_to_dir`](Self::save_to_dir).
    /// Returns a manager in whatever state it was saved (Active, Paused, etc.).
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let config_path = dir.join("config.yaml");
        let config = ColonyConfig::load_from_file(&config_path)?;

        let state_path = dir.join("state.json");
        let state_bytes = std::fs::read(state_path)?;
        let snapshot: ColonyStateSnapshot = serde_json::from_slice(&state_bytes)?;

        let record = snapshot.record;
        let active = record.state == ColonyState::Active;

        let consensus = create_consensus(&config.consensus_script)?;
        let encoder = IotEncoder::from_base64_keys(&config.encoding_keys).unwrap_or_else(|e| {
            warn!("Failed to load encoding keys: {}", e);
            IotEncoder::new()
        });

        let nodes = NodeManager::new(record.colony_id, record.owner, config.allowed_nodes.clone());

        let batch_manager = BatchManager::new(
            record.colony_id,
            config.batch_size,
            config.batch_interval_secs,
            consensus,
        );

        // Note: BatchManager doesn't expose state restoration in full yet.
        // In a production system, we'd restore the state and counters here.
        // For now, the state is carried in the snapshot but not fully restored.
        let _ = (
            snapshot.batch_state,
            snapshot.current_height,
            snapshot.batch_count,
        );

        Ok(Self {
            record,
            config,
            nodes,
            batch_manager,
            encoder,
            active,
        })
    }

    /// Take a state snapshot (for testing / inspection).
    pub fn snapshot(&self) -> ColonyStateSnapshot {
        ColonyStateSnapshot {
            record: self.record.clone(),
            config: self.config.clone(),
            batch_state: self.batch_manager.state().clone(),
            current_height: self.batch_manager.current_height(),
            batch_count: self.batch_manager.batch_count(),
            last_batch_time: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConsensusScriptConfig;
    use crate::node_manager::NodeStatus;
    use dezon_core::types::ChainParams;

    fn test_owner() -> Address {
        Address::new([1u8; 20])
    }

    fn make_manager() -> ColonyManager {
        let colony_id = ColonyId::from_seed("manager-test");
        let params = ChainParams::colony_default(colony_id, "test".to_string());
        let record = ColonyRecord::new(colony_id, test_owner(), params, 1000, 1, 1);
        let config = ColonyConfig::new(record.colony_id, "test".to_string(), test_owner());
        ColonyManager::create(record, config).unwrap()
    }

    fn make_request_for(colony_id: &ColonyId, node_id: &str) -> JoinRequest {
        JoinRequest::new(
            *colony_id,
            node_id.to_string(),
            vec![0u8; 48],
            vec![0u8; 96],
            100,
        )
    }

    fn make_request(node_id: &str) -> JoinRequest {
        make_request_for(&ColonyId::from_seed("manager-test"), node_id)
    }

    #[test]
    fn test_create_colony() {
        let mgr = make_manager();
        assert_eq!(mgr.record().state, ColonyState::Pending);
        assert!(!mgr.is_active());
    }

    #[test]
    fn test_activate() {
        let mut mgr = make_manager();
        mgr.activate([42u8; 32], 10).unwrap();
        assert!(mgr.is_active());
        assert_eq!(mgr.record().state, ColonyState::Active);
        assert_eq!(mgr.record().genesis_hash, Some([42u8; 32]));
    }

    #[test]
    fn test_pause_resume() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        assert!(mgr.is_active());

        mgr.pause().unwrap();
        assert!(!mgr.is_active());
        assert_eq!(mgr.record().state, ColonyState::Paused);

        mgr.resume().unwrap();
        assert!(mgr.is_active());
        assert_eq!(mgr.record().state, ColonyState::Active);
    }

    #[test]
    fn test_terminate() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.terminate(Some("done".to_string())).unwrap();
        assert!(!mgr.is_active());
        assert_eq!(mgr.record().state, ColonyState::Terminated);
        assert_eq!(mgr.record().termination_reason, Some("done".to_string()));
    }

    #[test]
    fn test_join_requires_active() {
        let mut mgr = make_manager();
        // Colony is pending, join should fail
        assert!(mgr.join(make_request("node-1")).is_err());

        mgr.activate([0u8; 32], 1).unwrap();
        let member = mgr.join(make_request("node-1")).unwrap();
        // Not on allowlist → pending
        assert_eq!(member.status, NodeStatus::Pending);
    }

    #[test]
    fn test_join_auto_approve() {
        let colony_id = ColonyId::from_seed("auto-approve");
        let params = ChainParams::colony_default(colony_id, "test".to_string());
        let record = ColonyRecord::new(colony_id, test_owner(), params, 1000, 1, 1);
        let mut config = ColonyConfig::new(record.colony_id, "test".to_string(), test_owner());
        config.allow_node("node-1".to_string());

        let mut mgr = ColonyManager::create(record, config).unwrap();
        mgr.activate([0u8; 32], 1).unwrap();

        let member = mgr.join(make_request_for(&colony_id, "node-1")).unwrap();
        assert_eq!(member.status, NodeStatus::Active);
        assert_eq!(mgr.active_node_count(), 1);
    }

    #[test]
    fn test_approve_join() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();

        mgr.join(make_request("node-1")).unwrap();
        assert_eq!(mgr.active_node_count(), 0);

        mgr.approve_join("node-1", &test_owner(), 200).unwrap();
        assert_eq!(mgr.active_node_count(), 1);
    }

    #[test]
    fn test_submit_iot_data() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.join(make_request("node-1")).unwrap();
        mgr.approve_join("node-1", &test_owner(), 200).unwrap();

        let accepted = mgr
            .submit_iot_data(
                "device-1".to_string(),
                serde_json::json!({"temp": 22.5}),
                1,
                1000,
                None,
            )
            .unwrap();
        assert!(accepted);
        assert_eq!(mgr.pending_tx_count(), 1);
    }

    #[test]
    fn test_submit_iot_data_with_encoding() {
        let colony_id = ColonyId::from_seed("encoding-test");
        let params = ChainParams::colony_default(colony_id, "test".to_string());
        let record = ColonyRecord::new(colony_id, test_owner(), params, 1000, 1, 1);
        let mut config = ColonyConfig::new(record.colony_id, "test".to_string(), test_owner());
        config
            .add_encoding_key("primary".to_string(), ColonyConfig::generate_encoding_key())
            .unwrap();

        let mut mgr = ColonyManager::create(record, config).unwrap();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.join(make_request_for(&colony_id, "node-1")).unwrap();
        mgr.approve_join("node-1", &test_owner(), 200).unwrap();

        let data = serde_json::json!({"temp": 22.5, "humidity": 45});
        let accepted = mgr
            .submit_iot_data(
                "device-1".to_string(),
                data.clone(),
                1,
                1000,
                Some("primary"),
            )
            .unwrap();
        assert!(accepted);
        assert_eq!(mgr.pending_tx_count(), 1);
    }

    #[test]
    fn test_produce_batch_size_trigger() {
        let colony_id = ColonyId::from_seed("batch-trigger");
        let params = ChainParams::colony_default(colony_id, "test".to_string());
        let record = ColonyRecord::new(colony_id, test_owner(), params, 1000, 1, 1);
        let mut config = ColonyConfig::new(record.colony_id, "test".to_string(), test_owner());
        config.batch_size = 2; // small for testing
        config.allow_node("node-1".to_string());

        let mut mgr = ColonyManager::create(record, config).unwrap();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.join(make_request_for(&colony_id, "node-1")).unwrap();

        // Submit 2 txs
        mgr.submit_iot_data("d1".to_string(), serde_json::json!({"v": 1}), 1, 1000, None)
            .unwrap();
        assert!(!mgr.should_produce_batch(2000)); // only 1 tx

        mgr.submit_iot_data("d2".to_string(), serde_json::json!({"v": 2}), 2, 1001, None)
            .unwrap();
        assert!(mgr.should_produce_batch(2000)); // 2 txs == batch_size

        let batch = mgr.produce_batch_if_ready(2000).unwrap();
        assert!(batch.is_some());
        let batch = batch.unwrap();
        assert_eq!(batch.tx_count(), 2);
        assert_eq!(mgr.batch_count(), 1);
        assert_eq!(mgr.pending_tx_count(), 0);
    }

    #[test]
    fn test_produce_batch_no_trigger() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.join(make_request("node-1")).unwrap();
        mgr.approve_join("node-1", &test_owner(), 200).unwrap();

        mgr.submit_iot_data("d1".to_string(), serde_json::json!({"v": 1}), 1, 1000, None)
            .unwrap();

        // Only 1 tx with batch_size=1000 → no batch
        let result = mgr.produce_batch_if_ready(2000).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_force_produce_batch() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.join(make_request("node-1")).unwrap();
        mgr.approve_join("node-1", &test_owner(), 200).unwrap();

        mgr.submit_iot_data("d1".to_string(), serde_json::json!({"v": 1}), 1, 1000, None)
            .unwrap();

        let batch = mgr.force_produce_batch(2000).unwrap();
        assert!(batch.is_some());
        assert_eq!(batch.unwrap().tx_count(), 1);
    }

    #[test]
    fn test_update_config_owner_only() {
        let mut mgr = make_manager();
        let impostor = Address::new([99u8; 20]);
        let new_config = mgr.config().clone();
        assert!(mgr.update_config(&impostor, new_config).is_err());
    }

    #[test]
    fn test_update_config_bumps_version() {
        let mut mgr = make_manager();
        let mut new_config = mgr.config().clone();
        new_config.batch_size = 500;
        let v0 = mgr.config().version;

        mgr.update_config(&test_owner(), new_config).unwrap();
        assert_eq!(mgr.config().version, v0 + 1);
        assert_eq!(mgr.config().batch_size, 500);
    }

    #[test]
    fn test_update_config_lua_consensus() {
        let colony_id = ColonyId::from_seed("lua-update");
        let params = ChainParams::colony_default(colony_id, "test".to_string());
        let record = ColonyRecord::new(colony_id, test_owner(), params, 1000, 1, 1);
        let config = ColonyConfig::new(record.colony_id, "test".to_string(), test_owner());
        let mut mgr = ColonyManager::create(record, config).unwrap();

        // Update to Lua consensus
        let mut new_config = mgr.config().clone();
        new_config.consensus_script = ConsensusScriptConfig::Inline(
            "function validate_tx(d,s,t) return true end\nfunction select_producer(r,n) return (r%n)+1 end\nfunction apply_state(s,t) return s end"
                .to_string(),
        );
        mgr.update_config(&test_owner(), new_config).unwrap();
        // Should not panic
    }

    #[test]
    fn test_save_load_roundtrip() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        mgr.join(make_request("node-1")).unwrap();
        mgr.approve_join("node-1", &test_owner(), 200).unwrap();
        mgr.submit_iot_data("d1".to_string(), serde_json::json!({"v": 1}), 1, 1000, None)
            .unwrap();
        mgr.force_produce_batch(2000).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        mgr.save_to_dir(tmp.path()).unwrap();

        let loaded = ColonyManager::load_from_dir(tmp.path()).unwrap();
        assert_eq!(loaded.colony_id(), mgr.colony_id());
        assert_eq!(loaded.config().name, mgr.config().name);
    }

    #[test]
    fn test_submit_when_not_active_errors() {
        let mut mgr = make_manager();
        let result =
            mgr.submit_iot_data("d1".to_string(), serde_json::json!({"v": 1}), 1, 1000, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_snapshot() {
        let mut mgr = make_manager();
        mgr.activate([0u8; 32], 1).unwrap();
        let snapshot = mgr.snapshot();
        assert_eq!(snapshot.record.state, ColonyState::Active);
        assert_eq!(snapshot.batch_count, 0);
    }

    #[test]
    fn test_multi_node_colony() {
        let colony_id = ColonyId::from_seed("multi-node");
        let params = ChainParams::colony_default(colony_id, "test".to_string());
        let record = ColonyRecord::new(colony_id, test_owner(), params, 1000, 1, 1);
        let mut config = ColonyConfig::new(record.colony_id, "test".to_string(), test_owner());
        config.allow_node("node-a".to_string());
        config.allow_node("node-b".to_string());
        config.allow_node("node-c".to_string());
        config.batch_size = 3;

        let mut mgr = ColonyManager::create(record, config).unwrap();
        mgr.activate([0u8; 32], 1).unwrap();

        // All three join
        for node_id in &["node-a", "node-b", "node-c"] {
            let mut req = make_request(node_id);
            req.colony_id = ColonyId::from_seed("multi-node");
            let member = mgr.join(req).unwrap();
            assert_eq!(member.status, NodeStatus::Active);
        }
        assert_eq!(mgr.active_node_count(), 3);

        // Submit txs and produce batch
        for i in 1..=3 {
            mgr.submit_iot_data(
                "device".to_string(),
                serde_json::json!({"reading": i}),
                i,
                1000 + i,
                None,
            )
            .unwrap();
        }

        let batch = mgr.produce_batch_if_ready(5000).unwrap().unwrap();
        assert_eq!(batch.tx_count(), 3);
        // Producer should be one of the three nodes (round-robin picks node-a for round 0)
        assert!(["node-a", "node-b", "node-c"].contains(&batch.producer.as_str()));
    }
}
