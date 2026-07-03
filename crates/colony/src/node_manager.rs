//! Colony node manager — membership and join/leave lifecycle.
//!
//! Each Colony has a [`NodeManager`] that tracks which nodes are members,
//! handles join requests, and enforces the private access model:
//!
//! 1. A node submits a [`JoinRequest`] with its credentials (node ID, public key,
//!    signature).
//! 2. If the node is on the Colony config's `allowed_nodes` allowlist, it is
//!    **auto-approved** and immediately becomes an [`NodeStatus::Active`] member.
//! 3. Otherwise, the request is queued as `Pending` and awaits owner approval.
//! 4. The Colony owner can approve or reject pending requests.
//! 5. The owner can remove an active member at any time.
//!
//! This module is Colony-side only — it does not validate mainnet staking.

use anyhow::{bail, Result};
use dezon_core::types::{Address, ColonyId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Node status
// ---------------------------------------------------------------------------

/// Membership status of a node within a Colony.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeStatus {
    /// Join request submitted, awaiting owner approval.
    Pending,

    /// Owner-approved and actively participating in the Colony.
    Active,

    /// Removed by the owner (no longer a member).
    Removed,
}

impl std::fmt::Display for NodeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Active => write!(f, "active"),
            Self::Removed => write!(f, "removed"),
        }
    }
}

// ---------------------------------------------------------------------------
// Node member
// ---------------------------------------------------------------------------

/// A node that is a member of (or requesting to join) a Colony.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeMember {
    /// Unique node identifier (public key or peer ID, hex-encoded).
    pub node_id: String,

    /// On-chain address associated with the node (if staking).
    #[serde(default)]
    pub address: Option<Address>,

    /// BLS public key of the node (48 bytes compressed G1).
    pub pubkey: Vec<u8>,

    /// Unix timestamp when the node requested to join.
    pub requested_at: u64,

    /// Unix timestamp when the node was approved (if active).
    #[serde(default)]
    pub approved_at: Option<u64>,

    /// Current membership status.
    pub status: NodeStatus,
}

impl NodeMember {
    /// Create a new pending member.
    pub fn new_pending(node_id: String, pubkey: Vec<u8>, requested_at: u64) -> Self {
        Self {
            node_id,
            address: None,
            pubkey,
            requested_at,
            approved_at: None,
            status: NodeStatus::Pending,
        }
    }

    /// Returns true if the node is actively participating.
    pub fn is_active(&self) -> bool {
        self.status == NodeStatus::Active
    }

    /// Returns true if the node is pending approval.
    pub fn is_pending(&self) -> bool {
        self.status == NodeStatus::Pending
    }
}

// ---------------------------------------------------------------------------
// Join request
// ---------------------------------------------------------------------------

/// A request from a node to join a Colony.
///
/// The node signs the request with its BLS private key to prove identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The Colony being joined.
    pub colony_id: ColonyId,

    /// The requesting node's unique identifier.
    pub node_id: String,

    /// The requesting node's BLS public key (48 bytes).
    pub pubkey: Vec<u8>,

    /// BLS signature over the join request payload (for identity proof).
    pub signature: Vec<u8>,

    /// Optional on-chain address (for staked nodes).
    #[serde(default)]
    pub address: Option<Address>,

    /// Unix timestamp of the request.
    pub timestamp: u64,
}

impl JoinRequest {
    /// Create a new join request.
    pub fn new(
        colony_id: ColonyId,
        node_id: String,
        pubkey: Vec<u8>,
        signature: Vec<u8>,
        timestamp: u64,
    ) -> Self {
        Self {
            colony_id,
            node_id,
            pubkey,
            signature,
            address: None,
            timestamp,
        }
    }

    /// Serialize for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Node manager
// ---------------------------------------------------------------------------

/// Manages node membership for a single Colony.
///
/// Enforces the private access model: nodes must be on the allowlist or
/// manually approved by the Colony owner.
pub struct NodeManager {
    /// The Colony this manager belongs to.
    colony_id: ColonyId,

    /// The Colony owner (can approve/reject/remove members).
    owner: Address,

    /// Allowlist of node IDs that auto-approve on join.
    allowed_nodes: Vec<String>,

    /// All known members, keyed by node_id.
    members: HashMap<String, NodeMember>,

    /// Pending join requests awaiting owner approval.
    pending: Vec<JoinRequest>,
}

impl NodeManager {
    /// Create a new node manager.
    pub fn new(colony_id: ColonyId, owner: Address, allowed_nodes: Vec<String>) -> Self {
        Self {
            colony_id,
            owner,
            allowed_nodes,
            members: HashMap::new(),
            pending: Vec::new(),
        }
    }

    /// Update the allowlist (e.g., when the Colony config changes).
    pub fn set_allowed_nodes(&mut self, allowed: Vec<String>) {
        self.allowed_nodes = allowed;
    }

    /// Returns true if the node_id is on the allowlist.
    pub fn is_allowed(&self, node_id: &str) -> bool {
        self.allowed_nodes.iter().any(|n| n == node_id)
    }

    /// Process a join request.
    ///
    /// - If the node is on the allowlist → auto-approve, becomes `Active`.
    /// - Otherwise → queued as `Pending` for owner approval.
    ///
    /// Returns the resulting [`NodeMember`] status.
    pub fn request_join(&mut self, request: JoinRequest) -> Result<NodeMember> {
        // Validate the request is for this Colony
        if request.colony_id != self.colony_id {
            bail!(
                "Join request is for Colony {} but manager handles {}",
                request.colony_id.short_display(),
                self.colony_id.short_display(),
            );
        }

        // Check if already a member
        if let Some(existing) = self.members.get(&request.node_id) {
            if existing.is_active() {
                bail!("Node {} is already an active member", request.node_id);
            }
            if existing.is_pending() {
                bail!(
                    "Node {} already has a pending join request",
                    request.node_id
                );
            }
            // If removed, allow re-joining
        }

        // Create the member record
        let mut member = NodeMember::new_pending(
            request.node_id.clone(),
            request.pubkey.clone(),
            request.timestamp,
        );
        member.address = request.address;

        // Auto-approve if on allowlist
        if self.is_allowed(&request.node_id) {
            member.status = NodeStatus::Active;
            member.approved_at = Some(request.timestamp);
            info!(
                "Node {} auto-approved (allowlist) for Colony {}",
                request.node_id,
                self.colony_id.short_display(),
            );
        } else {
            // Queue for owner approval
            self.pending.push(request.clone());
            info!(
                "Node {} join request queued for owner approval (Colony {})",
                request.node_id,
                self.colony_id.short_display(),
            );
        }

        self.members.insert(request.node_id.clone(), member.clone());
        Ok(member)
    }

    /// Owner approves a pending join request.
    ///
    /// Returns the approved member.
    pub fn approve_join(
        &mut self,
        node_id: &str,
        approver: &Address,
        now: u64,
    ) -> Result<NodeMember> {
        if approver != &self.owner {
            bail!("Only the Colony owner can approve join requests");
        }

        let member = self
            .members
            .get_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("Node {} not found", node_id))?;

        if !member.is_pending() {
            bail!(
                "Node {} is not pending approval (status: {})",
                node_id,
                member.status
            );
        }

        member.status = NodeStatus::Active;
        member.approved_at = Some(now);

        // Remove from pending queue
        self.pending.retain(|r| r.node_id != node_id);

        info!(
            "Node {} approved for Colony {}",
            node_id,
            self.colony_id.short_display(),
        );

        Ok(member.clone())
    }

    /// Owner rejects a pending join request.
    pub fn reject_join(&mut self, node_id: &str, approver: &Address) -> Result<()> {
        if approver != &self.owner {
            bail!("Only the Colony owner can reject join requests");
        }

        let member = self
            .members
            .get_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("Node {} not found", node_id))?;

        if !member.is_pending() {
            bail!(
                "Node {} is not pending (status: {})",
                node_id,
                member.status
            );
        }

        // Remove from pending queue and members
        self.pending.retain(|r| r.node_id != node_id);
        self.members.remove(node_id);

        warn!(
            "Node {} rejected from Colony {}",
            node_id,
            self.colony_id.short_display(),
        );

        Ok(())
    }

    /// Owner removes an active member.
    pub fn remove_node(&mut self, node_id: &str, owner: &Address) -> Result<()> {
        if owner != &self.owner {
            bail!("Only the Colony owner can remove members");
        }

        let member = self
            .members
            .get_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("Node {} not found", node_id))?;

        if !member.is_active() {
            bail!("Node {} is not active (status: {})", node_id, member.status);
        }

        member.status = NodeStatus::Removed;

        warn!(
            "Node {} removed from Colony {}",
            node_id,
            self.colony_id.short_display(),
        );

        Ok(())
    }

    /// Get all active members.
    pub fn active_members(&self) -> Vec<&NodeMember> {
        self.members.values().filter(|m| m.is_active()).collect()
    }

    /// Get all pending members.
    pub fn pending_members(&self) -> Vec<&NodeMember> {
        self.members.values().filter(|m| m.is_pending()).collect()
    }

    /// Get pending join requests.
    pub fn pending_requests(&self) -> &[JoinRequest] {
        &self.pending
    }

    /// Check if a node is an active member.
    pub fn is_member(&self, node_id: &str) -> bool {
        self.members
            .get(node_id)
            .map(|m| m.is_active())
            .unwrap_or(false)
    }

    /// Get a member by node_id.
    pub fn get_member(&self, node_id: &str) -> Option<&NodeMember> {
        self.members.get(node_id)
    }

    /// Get the list of active member node IDs (for consensus round-robin).
    pub fn active_node_ids(&self) -> Vec<String> {
        self.members
            .values()
            .filter(|m| m.is_active())
            .map(|m| m.node_id.clone())
            .collect()
    }

    /// Get the count of active members.
    pub fn active_count(&self) -> usize {
        self.active_members().len()
    }

    /// Get the Colony owner address.
    pub fn owner(&self) -> &Address {
        &self.owner
    }

    /// Get the Colony ID.
    pub fn colony_id(&self) -> &ColonyId {
        &self.colony_id
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_colony_id() -> ColonyId {
        ColonyId::from_seed("node-mgr-test")
    }

    fn test_owner() -> Address {
        Address::new([1u8; 20])
    }

    fn make_request(node_id: &str, ts: u64) -> JoinRequest {
        JoinRequest::new(
            test_colony_id(),
            node_id.to_string(),
            vec![0u8; 48], // dummy pubkey
            vec![0u8; 96], // dummy signature
            ts,
        )
    }

    #[test]
    fn test_auto_approve_allowlist() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec!["node-1".to_string()]);

        let member = mgr.request_join(make_request("node-1", 100)).unwrap();
        assert_eq!(member.status, NodeStatus::Active);
        assert!(mgr.is_member("node-1"));
        assert_eq!(mgr.active_count(), 1);
        assert!(mgr.pending_requests().is_empty());
    }

    #[test]
    fn test_queue_for_owner_approval() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);

        let member = mgr.request_join(make_request("node-x", 100)).unwrap();
        assert_eq!(member.status, NodeStatus::Pending);
        assert!(!mgr.is_member("node-x"));
        assert_eq!(mgr.pending_requests().len(), 1);
    }

    #[test]
    fn test_owner_approves_pending() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);

        mgr.request_join(make_request("node-1", 100)).unwrap();
        assert_eq!(mgr.pending_requests().len(), 1);

        let member = mgr.approve_join("node-1", &test_owner(), 200).unwrap();
        assert_eq!(member.status, NodeStatus::Active);
        assert!(mgr.is_member("node-1"));
        assert_eq!(mgr.pending_requests().len(), 0);
        assert_eq!(member.approved_at, Some(200));
    }

    #[test]
    fn test_non_owner_cannot_approve() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);
        mgr.request_join(make_request("node-1", 100)).unwrap();

        let impostor = Address::new([2u8; 20]);
        assert!(mgr.approve_join("node-1", &impostor, 200).is_err());
    }

    #[test]
    fn test_owner_rejects_pending() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);
        mgr.request_join(make_request("node-1", 100)).unwrap();
        assert_eq!(mgr.pending_requests().len(), 1);

        mgr.reject_join("node-1", &test_owner()).unwrap();
        assert_eq!(mgr.pending_requests().len(), 0);
        assert!(mgr.get_member("node-1").is_none());
    }

    #[test]
    fn test_owner_removes_active_member() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec!["node-1".to_string()]);

        mgr.request_join(make_request("node-1", 100)).unwrap();
        assert!(mgr.is_member("node-1"));

        mgr.remove_node("node-1", &test_owner()).unwrap();
        assert!(!mgr.is_member("node-1"));

        let member = mgr.get_member("node-1").unwrap();
        assert_eq!(member.status, NodeStatus::Removed);
    }

    #[test]
    fn test_cannot_join_twice_while_active() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec!["node-1".to_string()]);

        mgr.request_join(make_request("node-1", 100)).unwrap();
        // Second join should fail
        assert!(mgr.request_join(make_request("node-1", 200)).is_err());
    }

    #[test]
    fn test_cannot_join_twice_while_pending() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);

        mgr.request_join(make_request("node-1", 100)).unwrap();
        // Second join should fail
        assert!(mgr.request_join(make_request("node-1", 200)).is_err());
    }

    #[test]
    fn test_removed_node_can_rejoin() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec!["node-1".to_string()]);

        mgr.request_join(make_request("node-1", 100)).unwrap();
        mgr.remove_node("node-1", &test_owner()).unwrap();

        // Re-join should succeed (removed nodes can rejoin)
        let member = mgr.request_join(make_request("node-1", 300)).unwrap();
        assert_eq!(member.status, NodeStatus::Active);
    }

    #[test]
    fn test_wrong_colony_rejected() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);

        let mut req = make_request("node-1", 100);
        req.colony_id = ColonyId::from_seed("other-colony");

        assert!(mgr.request_join(req).is_err());
    }

    #[test]
    fn test_active_node_ids() {
        let mut mgr = NodeManager::new(
            test_colony_id(),
            test_owner(),
            vec!["node-a".to_string(), "node-b".to_string()],
        );

        mgr.request_join(make_request("node-a", 100)).unwrap();
        mgr.request_join(make_request("node-b", 200)).unwrap();

        let ids = mgr.active_node_ids();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&"node-a".to_string()));
        assert!(ids.contains(&"node-b".to_string()));
    }

    #[test]
    fn test_update_allowlist() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec![]);

        // Initially not allowed
        assert!(!mgr.is_allowed("node-1"));

        mgr.set_allowed_nodes(vec!["node-1".to_string()]);
        assert!(mgr.is_allowed("node-1"));
    }

    #[test]
    fn test_pending_and_active_lists() {
        let mut mgr = NodeManager::new(test_colony_id(), test_owner(), vec!["allowed".to_string()]);

        mgr.request_join(make_request("allowed", 100)).unwrap();
        mgr.request_join(make_request("stranger", 200)).unwrap();

        assert_eq!(mgr.active_members().len(), 1);
        assert_eq!(mgr.pending_members().len(), 1);
    }
}
