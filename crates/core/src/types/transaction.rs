use crate::types::multisig::MultisigPayload;
use crate::types::rag_proof::RAGProof;
/// Transaction type – wraps a RAG proposal with proof and metadata, or a coin transfer.
use crate::types::{Address, Hash, TxType, ZERO_ADDRESS, ZERO_HASH};
use serde::{Deserialize, Serialize};

/// A transaction in the blockchain.
///
/// Three variants exist:
/// - **Proposal** (`TxType::Proposal`): carries serialized RAG proposal data and an
///   optional committee proof. The `amount` and `recipient` fields are zero/empty.
/// - **Transfer** (`TxType::Transfer`): transfers `amount` tokens from `proposer` to
///   `recipient`. The `proposal_data` and `rag_proof` fields are empty/None.
/// - **Multisig** (`TxType::Multisig`): transfers tokens from a multisig account,
///   carrying a `multisig_payload` with M-of-N partial signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    /// The type of this transaction (proposal, transfer, or multisig).
    pub tx_type: TxType,

    /// Hash of the serialized proposal data (zero hash for transfers/multisig).
    pub proposal_hash: Hash,

    /// Serialized proposal bytes (empty for transfers/multisig).
    pub proposal_data: Vec<u8>,

    /// The RAG proof produced by the committee (None for transfers and multisig).
    pub rag_proof: Option<RAGProof>,

    /// Address of the transaction proposer / sender / multisig account.
    pub proposer: Address,

    /// Recipient address (zero address for proposals, inner recipient for multisig).
    pub recipient: Address,

    /// Amount to transfer (zero for proposals, transfer amount for transfers/multisig).
    pub amount: u128,

    /// Transaction nonce (for replay protection).
    pub nonce: u64,

    /// Gas price in smallest token unit (u128 for 18-decimal support).
    pub gas_price: u128,

    /// Transaction signature (serialized BLS sig, 48 bytes; empty for multisig).
    pub signature: Vec<u8>,

    /// Multisig payload (only present for TxType::Multisig).
    pub multisig_payload: Option<MultisigPayload>,
}

impl Transaction {
    /// Create a new RAG-proposal transaction.
    pub fn new(proposal_data: Vec<u8>, proposer: Address, nonce: u64, gas_price: u128) -> Self {
        let proposal_hash = Self::compute_proposal_hash(&proposal_data);
        Self {
            tx_type: TxType::Proposal,
            proposal_hash,
            proposal_data,
            rag_proof: None,
            proposer,
            recipient: ZERO_ADDRESS,
            amount: 0,
            nonce,
            gas_price,
            signature: Vec::new(),
            multisig_payload: None,
        }
    }

    /// Create a new RAG-proposal transaction with a proof already attached.
    pub fn with_proof(
        proposal_data: Vec<u8>,
        rag_proof: RAGProof,
        proposer: Address,
        nonce: u64,
        gas_price: u128,
    ) -> Self {
        let proposal_hash = Self::compute_proposal_hash(&proposal_data);
        Self {
            tx_type: TxType::Proposal,
            proposal_hash,
            proposal_data,
            rag_proof: Some(rag_proof),
            proposer,
            recipient: ZERO_ADDRESS,
            amount: 0,
            nonce,
            gas_price,
            signature: Vec::new(),
            multisig_payload: None,
        }
    }

    /// Create a new transfer transaction.
    ///
    /// Transfers `amount` tokens from `proposer` to `recipient`.
    pub fn new_transfer(
        amount: u128,
        recipient: Address,
        proposer: Address,
        nonce: u64,
        gas_price: u128,
    ) -> Self {
        Self {
            tx_type: TxType::Transfer,
            proposal_hash: ZERO_HASH,
            proposal_data: Vec::new(),
            rag_proof: None,
            proposer,
            recipient,
            amount,
            nonce,
            gas_price,
            signature: Vec::new(),
            multisig_payload: None,
        }
    }

    /// Create a new multisig transfer transaction.
    ///
    /// Transfers tokens from a multisig account (proposer) to the inner recipient,
    /// with M-of-N signatures in the payload.
    pub fn new_multisig_transfer(
        payload: MultisigPayload,
        proposer: Address,
        nonce: u64,
        gas_price: u128,
    ) -> Self {
        Self {
            tx_type: TxType::Multisig,
            proposal_hash: ZERO_HASH,
            proposal_data: Vec::new(),
            rag_proof: None,
            proposer,
            recipient: payload.inner_recipient,
            amount: payload.inner_amount,
            nonce,
            gas_price,
            signature: Vec::new(),
            multisig_payload: Some(payload),
        }
    }

    /// Compute SHA-256 hash of the proposal data.
    pub fn compute_proposal_hash(data: &[u8]) -> Hash {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(data);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Compute the hash of the entire transaction (for signing).
    /// Includes all fields except the signature itself.
    pub fn signing_hash(&self) -> Hash {
        use sha2::{Digest, Sha256};
        let mut buf = Vec::new();
        buf.push(self.tx_type.as_u8());
        buf.extend_from_slice(&self.proposal_hash);
        buf.extend_from_slice(&self.proposal_data);
        // Include rag_proof if present (serialized)
        if let Some(ref proof) = self.rag_proof {
            buf.extend_from_slice(&proof.to_bytes());
        }
        buf.extend_from_slice(self.proposer.as_bytes());
        buf.extend_from_slice(self.recipient.as_bytes());
        buf.extend_from_slice(&self.amount.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.gas_price.to_le_bytes());
        // Include multisig payload if present
        if let Some(ref payload) = self.multisig_payload {
            buf.extend_from_slice(&payload.to_bytes());
        }
        let hash = Sha256::digest(&buf);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Check if this transaction has a completed RAG proof.
    pub fn has_proof(&self) -> bool {
        self.rag_proof.is_some()
    }

    /// Check if this is a transfer transaction.
    pub fn is_transfer(&self) -> bool {
        self.tx_type == TxType::Transfer
    }

    /// Check if this is a proposal transaction.
    pub fn is_proposal(&self) -> bool {
        self.tx_type == TxType::Proposal
    }

    /// Check if this is a multisig transaction.
    pub fn is_multisig(&self) -> bool {
        self.tx_type == TxType::Multisig
    }

    /// Compute a simplified transaction hash for inclusion in Merkle tree.
    pub fn tx_hash(&self) -> Hash {
        self.signing_hash()
    }

    /// Check if the transaction is properly signed.
    ///
    /// Accepts either 48-byte or 96-byte compressed BLS signatures,
    /// matching the blst min_pk signature serialization formats.
    pub fn is_signed(&self) -> bool {
        !self.signature.is_empty() && (self.signature.len() == 48 || self.signature.len() == 96)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_creation() {
        let tx = Transaction::new(b"proposal data".to_vec(), Address::new([1u8; 20]), 0, 100);
        assert!(!tx.has_proof());
        assert!(tx.is_proposal());
        assert!(!tx.is_transfer());
        assert_eq!(tx.nonce, 0);
        assert!(!tx.is_signed());
        assert_eq!(tx.gas_price, 100);
        assert_eq!(tx.amount, 0);
        assert_eq!(tx.recipient, ZERO_ADDRESS);
    }

    #[test]
    fn test_transfer_transaction_creation() {
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let tx = Transaction::new_transfer(
            1_000_000_000_000_000_000u128, // 1 token
            recipient.clone(),
            sender.clone(),
            5,
            10,
        );
        assert!(tx.is_transfer());
        assert!(!tx.is_proposal());
        assert_eq!(tx.amount, 1_000_000_000_000_000_000u128);
        assert_eq!(tx.recipient, recipient);
        assert_eq!(tx.proposer, sender);
        assert_eq!(tx.proposal_hash, ZERO_HASH);
        assert!(tx.proposal_data.is_empty());
        assert!(tx.rag_proof.is_none());
        assert_eq!(tx.nonce, 5);
        assert_eq!(tx.gas_price, 10);
    }

    #[test]
    fn test_proposal_hash_deterministic() {
        let data = b"test proposal data".to_vec();
        let hash1 = Transaction::compute_proposal_hash(&data);
        let hash2 = Transaction::compute_proposal_hash(&data);
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, ZERO_HASH);
    }

    #[test]
    fn test_signing_hash_includes_type() {
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let proposal_tx = Transaction::new(b"data".to_vec(), sender.clone(), 0, 1);
        let transfer_tx = Transaction::new_transfer(100, recipient.clone(), sender.clone(), 0, 1);
        // Different tx types should produce different signing hashes
        assert_ne!(proposal_tx.signing_hash(), transfer_tx.signing_hash());
    }
}
