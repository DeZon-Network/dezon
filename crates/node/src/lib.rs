//! # dezon-node
//!
//! Dezon node runtime binary crate. Exposes:
//! - [`cli`] – CLI subcommands (start, submit-proposal, status, index-kb, colony)
//! - [`node`] – multi-chain node runtime (P2P swarm, consensus engine, HTTP API)
//!
//! The binary entry point is in `src/main.rs`.

pub mod cli;
pub mod node;
