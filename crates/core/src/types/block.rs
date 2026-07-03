use crate::types::transaction::Transaction;
/// Block and BlockHeader types – the core data structures of the blockchain.
use crate::types::{Address, ChainId, Hash, ZERO_ADDRESS, ZERO_HASH};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Block header containing metadata and cryptographic commitments.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Chain this block belongs to (Main or Colony).
    pub chain_id: ChainId,

    /// Hash of the parent block.
    pub parent_hash: Hash,

    /// Block height (sequential number).
    pub height: u64,

    /// Unix timestamp (seconds) when the block was created.
    pub timestamp: u64,

    /// Address of the block proposer (selected by PoS).
    pub proposer: Address,

    /// Merkle root of all transactions in this block.
    pub transactions_root: Hash,

    /// Root hash of the world state after applying this block.
    pub state_root: Hash,

    /// Commitment to the current committee.
    pub committee_root: Hash,

    /// VRF seed for the next committee selection.
    pub vrf_seed: [u8; 32],

    /// Signature of the block proposer (serialized BLS sig, 48 bytes).
    pub proposer_signature: Vec<u8>,
}

impl BlockHeader {
    /// Create a new block header for the main chain.
    pub fn new(parent_hash: Hash, height: u64, proposer: Address) -> Self {
        Self::with_chain_id(ChainId::Main, parent_hash, height, proposer)
    }

    /// Create a new block header for a specific chain.
    pub fn with_chain_id(
        chain_id: ChainId,
        parent_hash: Hash,
        height: u64,
        proposer: Address,
    ) -> Self {
        Self {
            chain_id,
            parent_hash,
            height,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            proposer,
            transactions_root: ZERO_HASH,
            state_root: ZERO_HASH,
            committee_root: ZERO_HASH,
            vrf_seed: [0u8; 32],
            proposer_signature: Vec::new(),
        }
    }

    /// Serialize this header to bytes for hashing.
    /// Hash is computed over all fields except the proposer_signature itself.
    pub fn hash_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.chain_id.as_bytes());
        buf.extend_from_slice(&self.parent_hash);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(self.proposer.as_bytes());
        buf.extend_from_slice(&self.transactions_root);
        buf.extend_from_slice(&self.state_root);
        buf.extend_from_slice(&self.committee_root);
        buf.extend_from_slice(&self.vrf_seed);
        buf
    }

    /// Compute the SHA-256 hash of this block header.
    pub fn compute_hash(&self) -> Hash {
        use sha2::{Digest, Sha256};
        let bytes = self.hash_bytes();
        let hash = Sha256::digest(&bytes);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Create the genesis block header (main chain).
    pub fn genesis() -> Self {
        Self::genesis_for_chain(ChainId::Main)
    }

    /// Create a genesis block header for a specific chain.
    pub fn genesis_for_chain(chain_id: ChainId) -> Self {
        let mut header = Self::with_chain_id(chain_id, ZERO_HASH, 0, ZERO_ADDRESS);
        header.timestamp = 1700000000; // Fixed genesis timestamp
        header
    }

    /// Get the chain ID.
    pub fn chain_id(&self) -> &ChainId {
        &self.chain_id
    }
}

/// A complete block containing a header and transactions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    /// Block header.
    pub header: BlockHeader,

    /// Ordered list of transactions.
    pub transactions: Vec<Transaction>,

    /// Cached block hash (computed from header).
    pub hash: Hash,
}

impl Block {
    /// Create a new block from a header and transactions.
    /// Computes the block hash from the header.
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Self {
        let hash = header.compute_hash();
        Self {
            header,
            transactions,
            hash,
        }
    }

    /// Create the genesis block with no transactions (main chain).
    pub fn genesis() -> Self {
        let header = BlockHeader::genesis();
        Self::new(header, Vec::new())
    }

    /// Create a genesis block for a specific chain.
    pub fn genesis_for_chain(chain_id: ChainId) -> Self {
        let header = BlockHeader::genesis_for_chain(chain_id);
        Self::new(header, Vec::new())
    }

    /// Get the block height.
    pub fn height(&self) -> u64 {
        self.header.height
    }

    /// Get the chain ID.
    pub fn chain_id(&self) -> &ChainId {
        &self.header.chain_id
    }

    /// Check if this is the genesis block.
    pub fn is_genesis(&self) -> bool {
        self.header.height == 0 && self.header.parent_hash == ZERO_HASH
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_genesis_block() {
        let block = Block::genesis();
        assert!(block.is_genesis());
        assert_eq!(block.height(), 0);
        assert!(block.transactions.is_empty());
        assert!(block.chain_id().is_main());
    }

    #[test]
    fn test_block_header_hash_deterministic() {
        let header = BlockHeader::new([1u8; 32], 1, Address::new([2u8; 20]));
        let hash1 = header.compute_hash();
        let hash2 = header.compute_hash();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_block_creation() {
        let header = BlockHeader::new([1u8; 32], 5, Address::new([2u8; 20]));
        let block = Block::new(header, Vec::new());
        assert_eq!(block.height(), 5);
        assert!(!block.is_genesis());
        assert_eq!(block.hash, block.header.compute_hash());
    }

    #[test]
    fn test_genesis_block_for_colony() {
        let cid = ChainId::from_seed("test-colony");
        let block = Block::genesis_for_chain(cid.clone());
        assert!(block.is_genesis());
        assert!(!block.chain_id().is_main());
        assert_eq!(block.chain_id(), &cid);
    }

    #[test]
    fn test_block_hash_includes_chain_id() {
        let main_header = BlockHeader::new([1u8; 32], 1, Address::new([2u8; 20]));
        let colony_header = BlockHeader::with_chain_id(
            ChainId::from_seed("colony-a"),
            [1u8; 32],
            1,
            Address::new([2u8; 20]),
        );
        // Same height, parent, proposer — but different chain ID → different hash
        assert_ne!(main_header.compute_hash(), colony_header.compute_hash());
    }
}
