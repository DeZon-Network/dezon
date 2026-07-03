//! Two-way native coin bridge between the main chain and Colonies.
//!
//! The bridge enables token transfers between chains:
//!
//! **Main → Colony (Lock / Mint)**:
//! 1. User locks tokens on the main chain (escrowed in the Colony's bridge pool)
//! 2. A lock event is emitted
//! 3. The user (or a relayer) submits proof of the lock to the Colony
//! 4. The Colony mints equivalent tokens to the user's Colony address
//!
//! **Colony → Main (Burn / Unlock)**:
//! 1. User burns tokens on the Colony
//! 2. A burn event is emitted
//! 3. The user (or a relayer) submits proof of the burn to the main chain
//! 4. After an optimistic challenge period, the main chain unlocks tokens
//!
//! **Security model**:
//! - Bridge capacity is bounded by: escrow_amount + bridged_in - bridged_out
//! - An optimistic challenge period allows fraud proofs before unlocking
//! - Colony compromise is bounded to the escrowed amount on the main chain
//! - The registry's `bridge_accounting` tracks all flows

use anyhow::{bail, Result};
use dezon_core::types::{Address, ColonyId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::info;

// ---------------------------------------------------------------------------
// Bridge transfer types
// ---------------------------------------------------------------------------

/// Direction of a bridge transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    /// Main chain → Colony (lock on main, mint on Colony).
    Lock,
    /// Colony → Main chain (burn on Colony, unlock on main).
    Unlock,
}

impl std::fmt::Display for TransferDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock => write!(f, "lock"),
            Self::Unlock => write!(f, "unlock"),
        }
    }
}

/// Status of a bridge transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    /// Transfer initiated (lock/burn submitted).
    Pending,

    /// Transfer confirmed on the source chain, awaiting relay.
    Confirmed,

    /// Transfer completed (mint/unlock executed on destination).
    Completed,

    /// Transfer failed or challenged.
    Failed,

    /// Transfer is in the challenge period (for unlock operations).
    Challenged,
}

impl std::fmt::Display for TransferStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Confirmed => write!(f, "confirmed"),
            Self::Completed => write!(f, "completed"),
            Self::Failed => write!(f, "failed"),
            Self::Challenged => write!(f, "challenged"),
        }
    }
}

/// A bridge transfer record.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeTransfer {
    /// Unique transfer ID (hash-based).
    pub transfer_id: [u8; 32],

    /// The Colony involved in the transfer.
    pub colony_id: ColonyId,

    /// Direction: lock (main→colony) or unlock (colony→main).
    pub direction: TransferDirection,

    /// Amount being transferred (in base units, u128 with 18 decimals).
    pub amount: u128,

    /// Address of the sender (source chain).
    pub sender: Address,

    /// Address of the recipient (destination chain).
    pub recipient: Address,

    /// Current status.
    pub status: TransferStatus,

    /// Block height on the source chain when the transfer was initiated.
    pub source_height: u64,

    /// Block height on the destination chain when completed (if completed).
    pub dest_height: Option<u64>,

    /// Timestamp when the transfer was created.
    pub created_at: u64,

    /// Nonce for replay protection.
    pub nonce: u64,
}

impl BridgeTransfer {
    /// Create a new bridge transfer.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        colony_id: ColonyId,
        direction: TransferDirection,
        amount: u128,
        sender: Address,
        recipient: Address,
        source_height: u64,
        created_at: u64,
        nonce: u64,
    ) -> Self {
        let transfer_id =
            Self::compute_transfer_id(&colony_id, &direction, amount, &sender, &recipient, nonce);

        Self {
            transfer_id,
            colony_id,
            direction,
            amount,
            sender,
            recipient,
            status: TransferStatus::Pending,
            source_height,
            dest_height: None,
            created_at,
            nonce,
        }
    }

    /// Compute a deterministic transfer ID.
    pub fn compute_transfer_id(
        colony_id: &ColonyId,
        direction: &TransferDirection,
        amount: u128,
        sender: &Address,
        recipient: &Address,
        nonce: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_BRIDGE_TRANSFER:");
        hasher.update(colony_id.as_bytes());
        match direction {
            TransferDirection::Lock => hasher.update(b"lock"),
            TransferDirection::Unlock => hasher.update(b"unlock"),
        }
        hasher.update(amount.to_le_bytes());
        hasher.update(sender.as_bytes());
        hasher.update(recipient.as_bytes());
        hasher.update(nonce.to_le_bytes());
        let hash = hasher.finalize();
        let mut id = [0u8; 32];
        id.copy_from_slice(&hash);
        id
    }

    /// Confirm the transfer on the source chain.
    pub fn confirm(&mut self) -> Result<()> {
        match &self.status {
            TransferStatus::Pending => {
                self.status = TransferStatus::Confirmed;
                Ok(())
            }
            other => bail!("Cannot confirm transfer in state: {}", other),
        }
    }

    /// Complete the transfer on the destination chain.
    pub fn complete(&mut self, dest_height: u64) -> Result<()> {
        match &self.status {
            TransferStatus::Confirmed => {
                self.status = TransferStatus::Completed;
                self.dest_height = Some(dest_height);
                Ok(())
            }
            other => bail!("Cannot complete transfer in state: {}", other),
        }
    }

    /// Mark the transfer as failed.
    pub fn fail(&mut self) -> Result<()> {
        match &self.status {
            TransferStatus::Pending | TransferStatus::Confirmed => {
                self.status = TransferStatus::Failed;
                Ok(())
            }
            TransferStatus::Completed => {
                bail!("Cannot fail a completed transfer")
            }
            other => bail!("Cannot fail transfer in state: {}", other),
        }
    }

    /// Mark the transfer as challenged (fraud suspected).
    pub fn challenge(&mut self) -> Result<()> {
        match &self.status {
            TransferStatus::Confirmed => {
                self.status = TransferStatus::Challenged;
                Ok(())
            }
            other => bail!("Cannot challenge transfer in state: {}", other),
        }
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
// Bridge manager
// ---------------------------------------------------------------------------

/// Default challenge period in blocks for unlock (Colony → main) transfers.
pub const DEFAULT_CHALLENGE_PERIOD_BLOCKS: u64 = 100;

/// Manages the two-way bridge between main chain and a single Colony.
///
/// Tracks pending transfers, enforces capacity limits, and manages the
/// optimistic challenge period for unlock operations.
pub struct BridgeManager {
    /// The Colony this bridge manager handles.
    colony_id: ColonyId,

    /// Maximum bridge capacity (escrow + total_in - total_out).
    capacity: u128,

    /// Total tokens locked (main → Colony).
    total_locked: u128,

    /// Total tokens unlocked (Colony → main, completed).
    total_unlocked: u128,

    /// Pending and recent transfers, keyed by transfer_id.
    transfers: std::collections::HashMap<[u8; 32], BridgeTransfer>,

    /// Challenge period in blocks for unlock operations.
    challenge_period_blocks: u64,

    /// Next nonce for transfer ID generation.
    next_nonce: u64,
}

impl BridgeManager {
    /// Create a new bridge manager for a Colony.
    pub fn new(colony_id: ColonyId, capacity: u128, challenge_period_blocks: u64) -> Self {
        Self {
            colony_id,
            capacity,
            total_locked: 0,
            total_unlocked: 0,
            transfers: std::collections::HashMap::new(),
            challenge_period_blocks,
            next_nonce: 1,
        }
    }

    /// Create a bridge manager with default challenge period.
    pub fn with_defaults(colony_id: ColonyId, capacity: u128) -> Self {
        Self::new(colony_id, capacity, DEFAULT_CHALLENGE_PERIOD_BLOCKS)
    }

    /// Initiate a lock transfer (main → Colony).
    ///
    /// Checks capacity and creates a pending transfer.
    pub fn initiate_lock(
        &mut self,
        amount: u128,
        sender: Address,
        recipient: Address,
        source_height: u64,
        created_at: u64,
    ) -> Result<BridgeTransfer> {
        // Check capacity: locked + new amount must not exceed capacity
        if self.total_locked.saturating_add(amount) > self.capacity {
            bail!(
                "Bridge capacity exceeded: locked={}, new={}, capacity={}",
                self.total_locked,
                amount,
                self.capacity,
            );
        }

        let nonce = self.next_nonce;
        self.next_nonce += 1;

        let mut transfer = BridgeTransfer::new(
            self.colony_id,
            TransferDirection::Lock,
            amount,
            sender,
            recipient,
            source_height,
            created_at,
            nonce,
        );

        transfer.confirm()?;

        self.total_locked = self.total_locked.saturating_add(amount);
        self.transfers
            .insert(transfer.transfer_id, transfer.clone());

        info!(
            "Bridge lock initiated: amount={}, from={}, to={}",
            amount,
            hex::encode(&sender.as_bytes()[..4]),
            hex::encode(&recipient.as_bytes()[..4]),
        );

        Ok(transfer)
    }

    /// Complete a lock transfer (mint on Colony).
    pub fn complete_lock(&mut self, transfer_id: &[u8; 32], dest_height: u64) -> Result<()> {
        let transfer = self
            .transfers
            .get_mut(transfer_id)
            .ok_or_else(|| anyhow::anyhow!("Transfer not found"))?;

        if transfer.direction != TransferDirection::Lock {
            bail!("Transfer is not a lock operation");
        }

        transfer.complete(dest_height)?;

        info!(
            "Bridge lock completed: amount={}, dest_height={}",
            transfer.amount, dest_height,
        );

        Ok(())
    }

    /// Initiate an unlock transfer (Colony → main).
    ///
    /// Checks capacity and creates a pending transfer.
    pub fn initiate_unlock(
        &mut self,
        amount: u128,
        sender: Address,
        recipient: Address,
        source_height: u64,
        created_at: u64,
    ) -> Result<BridgeTransfer> {
        // Check capacity: unlocked + new amount must not exceed locked
        if self.total_unlocked.saturating_add(amount) > self.total_locked {
            bail!(
                "Bridge overdraft: unlocked={}, new={}, locked={}",
                self.total_unlocked,
                amount,
                self.total_locked,
            );
        }

        let nonce = self.next_nonce;
        self.next_nonce += 1;

        let mut transfer = BridgeTransfer::new(
            self.colony_id,
            TransferDirection::Unlock,
            amount,
            sender,
            recipient,
            source_height,
            created_at,
            nonce,
        );

        transfer.confirm()?;

        self.transfers
            .insert(transfer.transfer_id, transfer.clone());

        info!(
            "Bridge unlock initiated: amount={}, from={}, to={}",
            amount,
            hex::encode(&sender.as_bytes()[..4]),
            hex::encode(&recipient.as_bytes()[..4]),
        );

        Ok(transfer)
    }

    /// Complete an unlock transfer after the challenge period.
    ///
    /// The `current_height` must be at least `source_height + challenge_period`.
    pub fn complete_unlock(&mut self, transfer_id: &[u8; 32], current_height: u64) -> Result<()> {
        let transfer = self
            .transfers
            .get_mut(transfer_id)
            .ok_or_else(|| anyhow::anyhow!("Transfer not found"))?;

        if transfer.direction != TransferDirection::Unlock {
            bail!("Transfer is not an unlock operation");
        }

        // Check challenge period
        let min_height = transfer
            .source_height
            .saturating_add(self.challenge_period_blocks);
        if current_height < min_height {
            bail!(
                "Challenge period not expired: current={}, required>={}",
                current_height,
                min_height,
            );
        }

        transfer.complete(current_height)?;
        self.total_unlocked = self.total_unlocked.saturating_add(transfer.amount);

        info!(
            "Bridge unlock completed: amount={}, height={}",
            transfer.amount, current_height,
        );

        Ok(())
    }

    /// Challenge a pending unlock transfer.
    pub fn challenge_transfer(&mut self, transfer_id: &[u8; 32]) -> Result<()> {
        let transfer = self
            .transfers
            .get_mut(transfer_id)
            .ok_or_else(|| anyhow::anyhow!("Transfer not found"))?;

        transfer.challenge()?;
        info!("Transfer challenged: {}", hex::encode(&transfer_id[..8]));
        Ok(())
    }

    /// Fail a transfer (refund).
    pub fn fail_transfer(&mut self, transfer_id: &[u8; 32]) -> Result<()> {
        let transfer = self
            .transfers
            .get_mut(transfer_id)
            .ok_or_else(|| anyhow::anyhow!("Transfer not found"))?;

        let was_locked = transfer.direction == TransferDirection::Lock
            && matches!(
                transfer.status,
                TransferStatus::Pending | TransferStatus::Confirmed
            );

        transfer.fail()?;

        // Refund locked amount if this was a lock transfer
        if was_locked {
            self.total_locked = self.total_locked.saturating_sub(transfer.amount);
        }

        info!("Transfer failed: {}", hex::encode(&transfer_id[..8]));
        Ok(())
    }

    /// Get available capacity for new lock transfers.
    pub fn available_lock_capacity(&self) -> u128 {
        self.capacity.saturating_sub(self.total_locked)
    }

    /// Get available capacity for unlock transfers.
    pub fn available_unlock_capacity(&self) -> u128 {
        self.total_locked.saturating_sub(self.total_unlocked)
    }

    /// Get total locked amount.
    pub fn total_locked(&self) -> u128 {
        self.total_locked
    }

    /// Get total unlocked amount.
    pub fn total_unlocked(&self) -> u128 {
        self.total_unlocked
    }

    /// Get a transfer by ID.
    pub fn get_transfer(&self, transfer_id: &[u8; 32]) -> Option<&BridgeTransfer> {
        self.transfers.get(transfer_id)
    }

    /// Get all transfers.
    pub fn transfers(&self) -> Vec<&BridgeTransfer> {
        self.transfers.values().collect()
    }

    /// Get the number of transfers.
    pub fn len(&self) -> usize {
        self.transfers.len()
    }

    /// Check if no transfers exist.
    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_colony_id() -> ColonyId {
        ColonyId::from_seed("bridge-colony")
    }

    fn test_address(i: u8) -> Address {
        let mut addr = [0u8; 20];
        addr[0] = i;
        Address::new(addr)
    }

    #[test]
    fn test_transfer_id_deterministic() {
        let cid = test_colony_id();
        let id1 = BridgeTransfer::compute_transfer_id(
            &cid,
            &TransferDirection::Lock,
            1000,
            &test_address(1),
            &test_address(2),
            42,
        );
        let id2 = BridgeTransfer::compute_transfer_id(
            &cid,
            &TransferDirection::Lock,
            1000,
            &test_address(1),
            &test_address(2),
            42,
        );
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_transfer_id_differs_by_nonce() {
        let cid = test_colony_id();
        let id1 = BridgeTransfer::compute_transfer_id(
            &cid,
            &TransferDirection::Lock,
            1000,
            &test_address(1),
            &test_address(2),
            1,
        );
        let id2 = BridgeTransfer::compute_transfer_id(
            &cid,
            &TransferDirection::Lock,
            1000,
            &test_address(1),
            &test_address(2),
            2,
        );
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_transfer_lifecycle() {
        let cid = test_colony_id();
        let mut transfer = BridgeTransfer::new(
            cid,
            TransferDirection::Lock,
            500,
            test_address(1),
            test_address(2),
            10,
            100,
            1,
        );

        assert_eq!(transfer.status, TransferStatus::Pending);

        // Confirm
        transfer.confirm().unwrap();
        assert_eq!(transfer.status, TransferStatus::Confirmed);

        // Complete
        transfer.complete(20).unwrap();
        assert_eq!(transfer.status, TransferStatus::Completed);
        assert_eq!(transfer.dest_height, Some(20));

        // Can't fail a completed transfer
        assert!(transfer.fail().is_err());
    }

    #[test]
    fn test_transfer_serialization_roundtrip() {
        let cid = test_colony_id();
        let transfer = BridgeTransfer::new(
            cid,
            TransferDirection::Unlock,
            999,
            test_address(1),
            test_address(2),
            5,
            50,
            7,
        );
        let bytes = transfer.to_bytes();
        let restored = BridgeTransfer::from_bytes(&bytes).unwrap();
        assert_eq!(restored.transfer_id, transfer.transfer_id);
        assert_eq!(restored.amount, 999);
        assert_eq!(restored.direction, TransferDirection::Unlock);
    }

    #[test]
    fn test_bridge_lock_flow() {
        let mut mgr = BridgeManager::with_defaults(test_colony_id(), 10_000);

        // Lock 3000
        let transfer = mgr
            .initiate_lock(3000, test_address(1), test_address(2), 10, 100)
            .unwrap();

        assert_eq!(transfer.status, TransferStatus::Confirmed);
        assert_eq!(mgr.total_locked(), 3000);
        assert_eq!(mgr.available_lock_capacity(), 7000);

        // Complete the lock
        mgr.complete_lock(&transfer.transfer_id, 20).unwrap();
        let completed = mgr.get_transfer(&transfer.transfer_id).unwrap();
        assert_eq!(completed.status, TransferStatus::Completed);
    }

    #[test]
    fn test_bridge_unlock_flow() {
        let mut mgr = BridgeManager::new(test_colony_id(), 10_000, 10);

        // First lock to create capacity for unlock
        mgr.initiate_lock(5000, test_address(1), test_address(2), 10, 100)
            .unwrap();

        // Initiate unlock
        let transfer = mgr
            .initiate_unlock(2000, test_address(2), test_address(1), 20, 200)
            .unwrap();
        assert_eq!(transfer.status, TransferStatus::Confirmed);

        // Try to complete before challenge period — should fail
        assert!(mgr.complete_unlock(&transfer.transfer_id, 25).is_err());

        // Complete after challenge period (20 + 10 = 30)
        mgr.complete_unlock(&transfer.transfer_id, 35).unwrap();
        assert_eq!(mgr.total_unlocked(), 2000);
        assert_eq!(mgr.available_unlock_capacity(), 3000);
    }

    #[test]
    fn test_bridge_capacity_limits() {
        let mut mgr = BridgeManager::with_defaults(test_colony_id(), 5000);

        // Lock 5000 (full capacity)
        mgr.initiate_lock(5000, test_address(1), test_address(2), 1, 10)
            .unwrap();
        assert_eq!(mgr.available_lock_capacity(), 0);

        // Try to lock more — should fail
        assert!(mgr
            .initiate_lock(1, test_address(1), test_address(2), 2, 20)
            .is_err());
    }

    #[test]
    fn test_bridge_overdraft_prevented() {
        let mut mgr = BridgeManager::new(test_colony_id(), 10_000, 10);

        // Lock 5000
        mgr.initiate_lock(5000, test_address(1), test_address(2), 10, 100)
            .unwrap();

        // Try to unlock more than locked — should fail
        assert!(mgr
            .initiate_unlock(6000, test_address(2), test_address(1), 20, 200,)
            .is_err());
    }

    #[test]
    fn test_bridge_challenge() {
        let mut mgr = BridgeManager::new(test_colony_id(), 10_000, 10);

        mgr.initiate_lock(5000, test_address(1), test_address(2), 10, 100)
            .unwrap();

        let transfer = mgr
            .initiate_unlock(2000, test_address(2), test_address(1), 20, 200)
            .unwrap();

        // Challenge the unlock
        mgr.challenge_transfer(&transfer.transfer_id).unwrap();
        let challenged = mgr.get_transfer(&transfer.transfer_id).unwrap();
        assert_eq!(challenged.status, TransferStatus::Challenged);

        // Challenged transfer cannot be completed
        assert!(mgr.complete_unlock(&transfer.transfer_id, 100).is_err());
    }

    #[test]
    fn test_bridge_fail_refunds() {
        let mut mgr = BridgeManager::with_defaults(test_colony_id(), 10_000);

        let transfer = mgr
            .initiate_lock(3000, test_address(1), test_address(2), 10, 100)
            .unwrap();
        assert_eq!(mgr.total_locked(), 3000);

        // Fail the transfer — should refund
        mgr.fail_transfer(&transfer.transfer_id).unwrap();
        assert_eq!(mgr.total_locked(), 0);
        assert_eq!(mgr.available_lock_capacity(), 10_000);
    }

    #[test]
    fn test_bridge_nonexistent_transfer() {
        let mut mgr = BridgeManager::with_defaults(test_colony_id(), 10_000);
        let fake_id = [0u8; 32];
        assert!(mgr.complete_lock(&fake_id, 1).is_err());
        assert!(mgr.complete_unlock(&fake_id, 100).is_err());
        assert!(mgr.challenge_transfer(&fake_id).is_err());
        assert!(mgr.fail_transfer(&fake_id).is_err());
    }

    #[test]
    fn test_bridge_wrong_direction() {
        let mut mgr = BridgeManager::with_defaults(test_colony_id(), 10_000);

        // Create an unlock transfer
        let transfer = mgr
            .initiate_unlock(0, test_address(1), test_address(2), 10, 100)
            .unwrap();

        // Try to complete it as a lock — should fail
        assert!(mgr.complete_lock(&transfer.transfer_id, 20).is_err());
    }
}
