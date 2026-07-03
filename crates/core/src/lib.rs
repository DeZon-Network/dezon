//! # dezon-core
//!
//! Core primitives for the Dezon RAGChain blockchain:
//! - [`types`] – fundamental data structures (Hash, Address, Block, Transaction, etc.)
//! - [`crypto`] – BLS signatures, Merkle trees, VRF-based committee selection
//! - [`chain`] – blockchain core, world state, RocksDB persistence
//! - [`consensus`] – PoS with randomized committees, block proposal, RAG validation
//! - [`rag`] – embedding, generation, KB indexing, RAG engine orchestration
//!
//! This crate is the dependency root for all other Dezon crates. It contains no
//! networking, HTTP, or Colony-specific logic — only the chain primitives that
//! every chain (main or Colony) shares.

#![allow(unexpected_cfgs)]

pub mod chain;
pub mod consensus;
pub mod crypto;
pub mod rag;
pub mod types;

/// Re-export the most commonly used items at the crate root for convenience.
pub use types::{Address, Block, BlockHeader, CommitteeInfo, Hash, RAGProposal, Transaction};
