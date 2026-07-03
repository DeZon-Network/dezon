//! # dezon-api
//!
//! HTTP API server for Dezon nodes, built on axum.
//!
//! Provides REST endpoints for:
//! - Node status and chain info
//! - Balance queries (per-chain)
//! - Proposal submission
//! - Staking operations
//! - Colony management (create, info)
//! - Bridge operations (deposit, withdraw)
//!
//! Implemented in Phase 9.

pub mod server;
