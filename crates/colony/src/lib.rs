//! # dezon-colony
//!
//! Colony subsystem: sovereign, independently secured sub-chains for IoT/edge execution.
//!
//! This crate provides the Colony-specific logic that lives on top of
//! [`dezon-core`]:
//! - [`registry`] – Colony creation, lifecycle state machine, and the on-main-chain
//!   registry (records every Colony's metadata, owner, genesis hash, and status).
//! - [`checkpoint`] – periodic security anchors posted by a Colony to the main chain,
//!   carrying a BLS aggregate signature of the Colony committee and the new validator
//!   set hash for the next epoch.
//! - [`bridge`] – the two-way native-coin bridge: lock/mint for main→Colony deposits,
//!   burn/unlock for Colony→main withdrawals, with an optimistic challenge period.
//! - [`config`] – Colony configuration (YAML), distributed to all nodes.
//! - [`node_manager`] – Colony node membership with allowlist and owner approval.
//! - [`iot_tx`] – IoT transaction types for sensor/device data.
//! - [`encoding`] – AES-256-GCM encryption for IoT data payloads.
//! - [`consensus_script`] – Lua-based custom consensus script engine.
//! - [`batch`] – Batch block production with size and interval triggers.
//! - [`manager`] – Colony Manager facade tying all subsystems together.
//!
//! Security model: each Colony has fully independent security (its own validator set,
//! stake, committee, VRF entropy). The main chain only verifies checkpoint
//! signatures — it never executes Colony transactions. The bridge uses escrow
//! accounting so a Colony compromise is bounded to the escrowed amount.

pub mod batch;
pub mod bridge;
pub mod checkpoint;
pub mod config;
pub mod consensus_script;
pub mod encoding;
pub mod iot_tx;
pub mod manager;
pub mod node_manager;
pub mod registry;
