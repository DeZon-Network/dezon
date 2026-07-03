//! IoT transaction types — sensor/device data records for Colonies.
//!
//! In a Colony, transactions are real IoT/sensor data rather than financial
//! transfers. Each [`IotTransaction`] carries:
//!
//! - `data`: the raw JSON payload (e.g., `{"temperature": 23.5, "humidity": 45}`)
//! - `encoded_data`: AES-256-GCM encrypted version of `data` (using the Colony's
//!   `encoding_keys`), or `None` if encoding was not applied
//! - `hash`: SHA-256 of the original data (for later mainnet validation)
//! - `signature`: BLS signature from the sending device/node
//! - Standard fields: `tx_id`, `sender`, `timestamp`, `nonce`
//!
//! The `encoded_data` field allows the Colony to store a compact/encrypted
//! representation while still being able to verify integrity via `hash`.

use anyhow::Result;
use dezon_core::types::Hash;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// IoT transaction
// ---------------------------------------------------------------------------

/// A single IoT/sensor data transaction within a Colony.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IotTransaction {
    /// Transaction ID (hash of sender + nonce + data hash).
    pub tx_id: Hash,

    /// Sending device or node identifier.
    pub sender: String,

    /// Raw JSON payload (e.g., sensor readings).
    pub data: serde_json::Value,

    /// AES-256-GCM encrypted + base64-encoded version of `data` (optional).
    ///
    /// Present when the Colony config has encoding keys configured.
    /// Absent when encoding is not used (e.g., during testing).
    #[serde(default)]
    pub encoded_data: Option<String>,

    /// SHA-256 hash of the original (un-encoded) data JSON.
    pub hash: Hash,

    /// BLS signature over the signing payload (sender + nonce + hash + timestamp).
    ///
    /// 96 bytes (compressed G2) when signed; empty when unsigned.
    #[serde(default)]
    pub signature: Vec<u8>,

    /// Unix timestamp of the reading/transaction.
    pub timestamp: u64,

    /// Sender nonce (for ordering and replay protection).
    pub nonce: u64,
}

impl IotTransaction {
    /// Create a new unsigned IoT transaction.
    ///
    /// Computes `tx_id` and `hash` automatically.
    pub fn new(sender: String, data: serde_json::Value, nonce: u64, timestamp: u64) -> Self {
        let hash = Self::compute_data_hash(&data);
        let tx_id = Self::compute_tx_id(&sender, nonce, &hash, timestamp);

        Self {
            tx_id,
            sender,
            data,
            encoded_data: None,
            hash,
            signature: Vec::new(),
            timestamp,
            nonce,
        }
    }

    /// Compute SHA-256 hash of the canonical JSON data.
    pub fn compute_data_hash(data: &serde_json::Value) -> Hash {
        let json_bytes = serde_json::to_vec(data).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_IOT_DATA:");
        hasher.update(&json_bytes);
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Compute the transaction ID (deterministic).
    pub fn compute_tx_id(sender: &str, nonce: u64, data_hash: &Hash, timestamp: u64) -> Hash {
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_IOT_TX:");
        hasher.update(sender.as_bytes());
        hasher.update(nonce.to_le_bytes());
        hasher.update(data_hash);
        hasher.update(timestamp.to_le_bytes());
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Compute the signing payload hash (what the sender signs with BLS).
    ///
    /// This excludes the signature itself but includes sender, nonce,
    /// data hash, and timestamp.
    pub fn signing_hash(&self) -> Hash {
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_IOT_SIGN:");
        hasher.update(self.sender.as_bytes());
        hasher.update(self.nonce.to_le_bytes());
        hasher.update(self.hash);
        hasher.update(self.timestamp.to_le_bytes());
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Set the encoded data (called by the IotEncoder after encryption).
    pub fn set_encoded(&mut self, encoded: String) {
        self.encoded_data = Some(encoded);
    }

    /// Returns true if this transaction has a BLS signature.
    pub fn is_signed(&self) -> bool {
        self.signature.len() == 96
    }

    /// Verify the BLS signature against a public key.
    ///
    /// Uses BLS12-381 (the same scheme as the main chain).
    pub fn verify_signature(&self, pubkey: &[u8]) -> bool {
        if !self.is_signed() || pubkey.len() != 48 {
            return false;
        }
        let msg = self.signing_hash();
        dezon_core::crypto::bls::verify_signature(&msg, &self.signature, pubkey).unwrap_or(false)
    }

    /// Serialize for storage (JSON, since data is serde_json::Value).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Deserialize from bytes (JSON).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Get the data as a JSON string (for logging/display).
    pub fn data_json(&self) -> String {
        serde_json::to_string(&self.data).unwrap_or_else(|_| "<invalid>".to_string())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_data() -> serde_json::Value {
        serde_json::json!({
            "temperature": 23.5,
            "humidity": 45,
            "timestamp": "2026-01-01T00:00:00Z"
        })
    }

    #[test]
    fn test_create_iot_tx() {
        let tx = IotTransaction::new("device-001".to_string(), sample_data(), 1, 1700000000);

        assert_eq!(tx.sender, "device-001");
        assert_eq!(tx.nonce, 1);
        assert_eq!(tx.timestamp, 1700000000);
        assert!(!tx.is_signed());
        assert!(tx.encoded_data.is_none());
        // Hash should be non-zero
        assert_ne!(tx.hash, [0u8; 32]);
        assert_ne!(tx.tx_id, [0u8; 32]);
    }

    #[test]
    fn test_data_hash_deterministic() {
        let data = sample_data();
        let h1 = IotTransaction::compute_data_hash(&data);
        let h2 = IotTransaction::compute_data_hash(&data);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_data_hash_differs_for_different_data() {
        let data1 = serde_json::json!({"temp": 20.0});
        let data2 = serde_json::json!({"temp": 21.0});
        let h1 = IotTransaction::compute_data_hash(&data1);
        let h2 = IotTransaction::compute_data_hash(&data2);
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_tx_id_deterministic() {
        let data = sample_data();
        let hash = IotTransaction::compute_data_hash(&data);
        let id1 = IotTransaction::compute_tx_id("device-1", 1, &hash, 100);
        let id2 = IotTransaction::compute_tx_id("device-1", 1, &hash, 100);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_tx_id_differs_by_nonce() {
        let data = sample_data();
        let hash = IotTransaction::compute_data_hash(&data);
        let id1 = IotTransaction::compute_tx_id("device-1", 1, &hash, 100);
        let id2 = IotTransaction::compute_tx_id("device-1", 2, &hash, 100);
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_tx_id_differs_by_sender() {
        let data = sample_data();
        let hash = IotTransaction::compute_data_hash(&data);
        let id1 = IotTransaction::compute_tx_id("device-1", 1, &hash, 100);
        let id2 = IotTransaction::compute_tx_id("device-2", 1, &hash, 100);
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_signing_hash_deterministic() {
        let tx = IotTransaction::new("device-1".to_string(), sample_data(), 1, 100);
        let h1 = tx.signing_hash();
        let h2 = tx.signing_hash();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_serialization_roundtrip() {
        let tx = IotTransaction::new("device-1".to_string(), sample_data(), 5, 1700000000);
        let bytes = tx.to_bytes();
        let restored = IotTransaction::from_bytes(&bytes).unwrap();
        assert_eq!(restored.tx_id, tx.tx_id);
        assert_eq!(restored.sender, tx.sender);
        assert_eq!(restored.nonce, tx.nonce);
        assert_eq!(restored.hash, tx.hash);
        assert_eq!(restored.timestamp, tx.timestamp);
    }

    #[test]
    fn test_set_encoded() {
        let mut tx = IotTransaction::new("device-1".to_string(), sample_data(), 1, 100);
        assert!(tx.encoded_data.is_none());

        tx.set_encoded("base64-encoded-payload".to_string());
        assert_eq!(tx.encoded_data, Some("base64-encoded-payload".to_string()));
    }

    #[test]
    fn test_data_json() {
        let tx = IotTransaction::new(
            "device-1".to_string(),
            serde_json::json!({"temp": 20.0}),
            1,
            100,
        );
        let json = tx.data_json();
        assert!(json.contains("temp"));
        assert!(json.contains("20"));
    }

    #[test]
    fn test_verify_signature_unsupported() {
        let tx = IotTransaction::new("device-1".to_string(), sample_data(), 1, 100);
        // Unsigned tx should fail verification
        assert!(!tx.verify_signature(&[0u8; 48]));
    }
}
