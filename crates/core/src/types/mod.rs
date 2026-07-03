/// Core types module – shared structs used across the entire Dezon blockchain.
///
/// This module defines the fundamental data structures:
/// - Cryptographic primitives (Hash, Address, keys, signatures)
/// - Block and transaction types
/// - RAG proposal and proof types
/// - Consensus and committee types
/// - Node configuration
/// - Chain and Colony identifiers (ChainId, ColonyId, ChainParams)
pub mod address;
pub mod block;
pub mod chain_id;
pub mod committee;
pub mod config;
pub mod multisig;
pub mod proposal;
pub mod public_key;
pub mod rag_proof;
pub mod signature;
pub mod transaction;
pub mod tx_type;

pub use address::Address;
pub use block::{Block, BlockHeader};
pub use chain_id::{ChainId, ChainParams, ColonyId};
pub use committee::{CommitteeInfo, StakeInfo};
pub use config::{NodeConfig, NodeType};
pub use multisig::{MultisigConfig, MultisigPayload, MultisigSig, PublicKeyBytes};
pub use proposal::RAGProposal;
pub use public_key::BlsPublicKey;
pub use rag_proof::{RAGProof, ValidatorVote};
pub use signature::BlsSignature;
pub use transaction::Transaction;
pub use tx_type::TxType;

/// Hash type re-exported as a type alias for convenience.
/// Uses a 32-byte fixed array (SHA-256).
pub type Hash = [u8; 32];

/// The zero hash (all zeros). Useful as a placeholder for genesis blocks.
pub const ZERO_HASH: Hash = [0u8; 32];

/// The zero address (all zeros).
pub const ZERO_ADDRESS: Address = Address([0u8; 20]);

/// Default committee size (number of validators in a committee).
pub const COMMITTEE_SIZE: usize = 5;

/// Committee rotation interval in blocks.
pub const COMMITTEE_ROTATION_INTERVAL: u64 = 10;

/// Default RAG similarity threshold for committee agreement.
pub const DEFAULT_SIMILARITY_THRESHOLD: f32 = 0.85;

/// Default agreement ratio (2/3 supermajority).
pub const DEFAULT_AGREEMENT_RATIO: f32 = 0.67;

/// Gas price multiplier for RAG transactions (base units per gas unit).
pub const BASE_GAS_PRICE: u128 = 1;

/// Maximum gas limit for a single transaction.
pub const MAX_GAS_LIMIT: u128 = 1_000_000;

/// Light node maximum stored blocks.
pub const LIGHT_NODE_MAX_BLOCKS: usize = 100;

/// Default block timeout in seconds (time to propose next block).
pub const BLOCK_TIMEOUT_SECS: u64 = 5;

/// Token decimals for display purposes.
pub const TOKEN_DECIMALS: u8 = 18;
