use crate::crypto::bls::BlsKeyPair;
use crate::crypto::vrf;
use crate::types::{Address, Block, BlockHeader, CommitteeInfo, Hash, Transaction};
use anyhow::Result;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

/// Block proposer responsible for assembling and proposing new blocks.
pub struct BlockProposer {
    /// This proposer's keypair.
    keypair: BlsKeyPair,
}

impl BlockProposer {
    /// Create a new block proposer.
    pub fn new(keypair: BlsKeyPair) -> Self {
        Self { keypair }
    }

    /// Get the proposer's address.
    pub fn address(&self) -> Address {
        self.keypair.address()
    }

    /// Assemble a new block from pending transactions.
    ///
    /// # Arguments
    /// * `blockchain` - Reference to the current blockchain state
    /// * `transactions` - List of transactions to include
    /// * `parent_hash` - Hash of the parent block
    /// * `height` - Height of the new block
    /// * `committee` - Current committee info
    /// * `vrf_seed` - VRF seed for the next epoch
    /// * `state_root` - State root after applying transactions
    pub fn propose_block(
        &self,
        parent_hash: Hash,
        height: u64,
        transactions: Vec<Transaction>,
        state_root: Hash,
        committee: &CommitteeInfo,
        vrf_seed: [u8; 32],
    ) -> Result<Block> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Compute transactions merkle root (simplified: hash of all tx hashes)
        let transactions_root = compute_tx_root(&transactions);

        let mut header = BlockHeader {
            chain_id: crate::types::ChainId::Main,
            parent_hash,
            height,
            timestamp,
            proposer: self.address(),
            transactions_root,
            state_root,
            committee_root: committee.compute_hash(),
            vrf_seed,
            proposer_signature: Vec::new(),
        };

        // Sign the block header
        let header_bytes = header.hash_bytes();
        let signature = self.keypair.sign(&header_bytes)?;
        header.proposer_signature = signature;

        let block = Block::new(header, transactions);

        info!(
            "Block proposed: height={}, txs={}, proposer={}",
            block.height(),
            block.transactions.len(),
            self.address(),
        );

        Ok(block)
    }

    /// Check if this proposer should propose the next block.
    ///
    /// Given the current committee and seed, check if our address
    /// is the selected proposer.
    pub fn should_propose(
        &self,
        seed: &[u8],
        committee: &CommitteeInfo,
        validators: &[(Address, u128)],
    ) -> bool {
        if let Some(proposer) = vrf::select_proposer(seed, validators) {
            proposer == self.address() && committee.is_member(&self.address())
        } else {
            false
        }
    }
}

/// Compute a simplified root hash from a list of transactions.
/// Uses iterative hashing: H(H(H(tx1, tx2), tx3), ...)
fn compute_tx_root(txs: &[Transaction]) -> Hash {
    if txs.is_empty() {
        return [0u8; 32];
    }

    let mut current = txs[0].tx_hash();
    for tx in &txs[1..] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(current);
        hasher.update(tx.tx_hash());
        let hash = hasher.finalize();
        current.copy_from_slice(&hash);
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_block_proposal() {
        let kp = BlsKeyPair::generate_from_seed(b"proposer_seed").unwrap();
        let proposer = BlockProposer::new(kp);

        let committee = CommitteeInfo::new(vec![proposer.address()], vec![1u8; 32], 0);

        let block = proposer
            .propose_block([0u8; 32], 1, Vec::new(), [0u8; 32], &committee, [2u8; 32])
            .unwrap();

        assert_eq!(block.height(), 1);
        assert_eq!(block.header.proposer, proposer.address());
        assert!(!block.header.proposer_signature.is_empty());
    }

    #[test]
    fn test_compute_tx_root() {
        let tx1 =
            Transaction::new_transfer(100, Address::new([2; 20]), Address::new([1; 20]), 0, 100);
        let tx2 =
            Transaction::new_transfer(100, Address::new([3; 20]), Address::new([2; 20]), 1, 100);

        let root1 = compute_tx_root(&[tx1.clone(), tx2.clone()]);
        let root2 = compute_tx_root(&[tx1.clone(), tx2.clone()]);
        let root3 = compute_tx_root(&[tx2, tx1]);

        assert_eq!(root1, root2); // Deterministic
        assert_ne!(root1, root3); // Order matters
    }
}
