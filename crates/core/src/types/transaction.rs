/// Transaction type – a coin transfer or a multisig transfer.
use crate::types::multisig::MultisigPayload;
use crate::types::{Address, Hash, TxType};
use serde::{Deserialize, Serialize};

/// A transaction in the blockchain.
///
/// Two variants exist:
/// - **Transfer** (`TxType::Transfer`): transfers `amount` tokens from `proposer`
///   to `recipient`.
/// - **Multisig** (`TxType::Multisig`): transfers tokens from a multisig account,
///   carrying a `multisig_payload` with M-of-N partial signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    /// The type of this transaction (transfer or multisig).
    pub tx_type: TxType,

    /// Address of the transaction sender / multisig account.
    pub proposer: Address,

    /// Recipient address (inner recipient for multisig).
    pub recipient: Address,

    /// Amount to transfer.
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
            proposer,
            recipient: payload.inner_recipient,
            amount: payload.inner_amount,
            nonce,
            gas_price,
            signature: Vec::new(),
            multisig_payload: Some(payload),
        }
    }

    /// Compute the hash of the entire transaction (for signing).
    /// Includes all fields except the signature itself.
    pub fn signing_hash(&self) -> Hash {
        use sha2::{Digest, Sha256};
        let mut buf = Vec::new();
        buf.push(self.tx_type.as_u8());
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

    /// Check if this is a transfer transaction.
    pub fn is_transfer(&self) -> bool {
        self.tx_type == TxType::Transfer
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
    fn test_transfer_transaction_creation() {
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let tx = Transaction::new_transfer(
            1_000_000_000_000_000_000u128, // 1 token
            recipient,
            sender,
            5,
            10,
        );
        assert!(tx.is_transfer());
        assert!(!tx.is_multisig());
        assert_eq!(tx.amount, 1_000_000_000_000_000_000u128);
        assert_eq!(tx.recipient, recipient);
        assert_eq!(tx.proposer, sender);
        assert_eq!(tx.nonce, 5);
        assert_eq!(tx.gas_price, 10);
        assert!(tx.multisig_payload.is_none());
        assert!(!tx.is_signed());
    }

    #[test]
    fn test_signing_hash_includes_type() {
        let sender = Address::new([1u8; 20]);
        let recipient = Address::new([2u8; 20]);
        let mut tx = Transaction::new_transfer(100, recipient, sender, 0, 1);
        let hash_transfer = tx.signing_hash();
        tx.tx_type = TxType::Multisig;
        // Different tx types should produce different signing hashes
        assert_ne!(hash_transfer, tx.signing_hash());
    }
}
