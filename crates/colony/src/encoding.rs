//! IoT data encoding — AES-256-GCM encryption for Colony IoT payloads.
//!
//! The [`IotEncoder`] provides authenticated encryption for IoT sensor data
//! using AES-256-GCM. Each Colony configures one or more encoding keys
//! (identified by a `key_id`), allowing key rotation.
//!
//! ## Encoding format
//!
//! The encrypted output is a base64-encoded blob containing:
//! ```text
//! [12-byte nonce] [ciphertext + 16-byte GCM tag]
//! ```
//!
//! This compact format is suitable for constrained IoT devices and gateways.
//!
//! ## Key management
//!
//! Keys are 256-bit (32-byte) values, stored in the Colony config as
//! base64-encoded strings. The encoder decodes them on demand.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Result};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashMap;

/// Nonce size for AES-GCM (96 bits = 12 bytes, per NIST recommendation).
pub const NONCE_SIZE: usize = 12;

/// Key size for AES-256 (256 bits = 32 bytes).
pub const KEY_SIZE: usize = 32;

// ---------------------------------------------------------------------------
// IoT encoder
// ---------------------------------------------------------------------------

/// Encodes/encrypts IoT data using AES-256-GCM.
///
/// Each Colony typically has one encoder instance, initialized from the
/// Colony config's `encoding_keys` map.
pub struct IotEncoder {
    /// Decoded 256-bit keys, keyed by `key_id`.
    keys: HashMap<String, [u8; KEY_SIZE]>,
}

impl IotEncoder {
    /// Create a new empty encoder.
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    /// Create an encoder from a map of base64-encoded keys.
    pub fn from_base64_keys(keys: &HashMap<String, String>) -> Result<Self> {
        let mut encoder = Self::new();
        for (key_id, b64) in keys {
            encoder.add_key_from_base64(key_id.clone(), b64)?;
        }
        Ok(encoder)
    }

    /// Add a raw 32-byte key.
    pub fn add_key(&mut self, key_id: String, key: [u8; KEY_SIZE]) {
        self.keys.insert(key_id, key);
    }

    /// Add a key from a base64-encoded string.
    pub fn add_key_from_base64(&mut self, key_id: String, key_b64: &str) -> Result<()> {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(key_b64.as_bytes())
            .map_err(|e| anyhow::anyhow!("Invalid base64 key: {}", e))?;
        if decoded.len() != KEY_SIZE {
            bail!("Key must be {} bytes, got {}", KEY_SIZE, decoded.len(),);
        }
        let mut key = [0u8; KEY_SIZE];
        key.copy_from_slice(&decoded);
        self.keys.insert(key_id, key);
        Ok(())
    }

    /// Remove a key.
    pub fn remove_key(&mut self, key_id: &str) {
        self.keys.remove(key_id);
    }

    /// Check if a key exists.
    pub fn has_key(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Get the number of configured keys.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Encrypt raw bytes using AES-256-GCM.
    ///
    /// Returns a base64-encoded blob of `[nonce || ciphertext+tag]`.
    pub fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> Result<String> {
        let key_bytes = self
            .keys
            .get(key_id)
            .ok_or_else(|| anyhow::anyhow!("Encoding key '{}' not found", key_id))?;

        let key = Aes256Gcm::new_from_slice(key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid AES key: {}", e))?;

        // Generate a random 12-byte nonce
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = key
            .encrypt(nonce, plaintext)
            .map_err(|e| anyhow::anyhow!("AES-GCM encryption failed: {}", e))?;

        // Combine nonce + ciphertext
        let mut combined = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        Ok(base64::engine::general_purpose::STANDARD.encode(&combined))
    }

    /// Decrypt a base64-encoded blob produced by [`encrypt`](Self::encrypt).
    pub fn decrypt(&self, key_id: &str, encoded: &str) -> Result<Vec<u8>> {
        let key_bytes = self
            .keys
            .get(key_id)
            .ok_or_else(|| anyhow::anyhow!("Encoding key '{}' not found", key_id))?;

        let combined = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|e| anyhow::anyhow!("Invalid base64: {}", e))?;

        if combined.len() < NONCE_SIZE {
            bail!(
                "Encoded data too short (must be at least {} bytes)",
                NONCE_SIZE
            );
        }

        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_SIZE);
        let nonce = Nonce::from_slice(nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid AES key: {}", e))?;

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| anyhow::anyhow!("AES-GCM decryption failed: {}", e))
    }

    /// Encrypt a JSON value and return base64-encoded ciphertext.
    pub fn encrypt_json(&self, key_id: &str, data: &serde_json::Value) -> Result<String> {
        let json_bytes = serde_json::to_vec(data)?;
        self.encrypt(key_id, &json_bytes)
    }

    /// Decrypt base64-encoded ciphertext back to a JSON value.
    pub fn decrypt_json(&self, key_id: &str, encoded: &str) -> Result<serde_json::Value> {
        let plaintext = self.decrypt(key_id, encoded)?;
        let value: serde_json::Value = serde_json::from_slice(&plaintext)?;
        Ok(value)
    }

    /// Generate a new random 256-bit key and return it as base64.
    pub fn generate_key_b64() -> String {
        let key = Self::generate_key();
        base64::engine::general_purpose::STANDARD.encode(key)
    }

    /// Generate a new random 256-bit key as raw bytes.
    pub fn generate_key() -> [u8; KEY_SIZE] {
        let mut key = [0u8; KEY_SIZE];
        OsRng.fill_bytes(&mut key);
        key
    }
}

impl Default for IotEncoder {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_encoder() -> IotEncoder {
        let mut encoder = IotEncoder::new();
        encoder.add_key("primary".to_string(), IotEncoder::generate_key());
        encoder
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let encoder = test_encoder();
        let plaintext = b"hello iot world";

        let encoded = encoder.encrypt("primary", plaintext).unwrap();
        let decoded = encoder.decrypt("primary", &encoded).unwrap();

        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn test_encrypt_decrypt_json_roundtrip() {
        let encoder = test_encoder();
        let data = serde_json::json!({
            "temperature": 23.5,
            "humidity": 45,
            "device": "sensor-001"
        });

        let encoded = encoder.encrypt_json("primary", &data).unwrap();
        let decoded = encoder.decrypt_json("primary", &encoded).unwrap();

        assert_eq!(decoded, data);
    }

    #[test]
    fn test_ciphertext_differs_from_plaintext() {
        let encoder = test_encoder();
        let plaintext = b"hello";
        let encoded = encoder.encrypt("primary", plaintext).unwrap();

        // The encoded blob should not contain the plaintext
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .unwrap();
        assert!(!decoded.windows(plaintext.len()).any(|w| w == plaintext));
    }

    #[test]
    fn test_each_encryption_uses_unique_nonce() {
        let encoder = test_encoder();
        let plaintext = b"same data";

        let e1 = encoder.encrypt("primary", plaintext).unwrap();
        let e2 = encoder.encrypt("primary", plaintext).unwrap();

        // Same plaintext but different nonces → different ciphertexts
        assert_ne!(e1, e2);

        // Both should decrypt to the same plaintext
        assert_eq!(encoder.decrypt("primary", &e1).unwrap(), plaintext);
        assert_eq!(encoder.decrypt("primary", &e2).unwrap(), plaintext);
    }

    #[test]
    fn test_wrong_key_fails_decryption() {
        let mut encoder1 = IotEncoder::new();
        encoder1.add_key("k".to_string(), IotEncoder::generate_key());

        let mut encoder2 = IotEncoder::new();
        encoder2.add_key("k".to_string(), IotEncoder::generate_key());

        let encoded = encoder1.encrypt("k", b"secret").unwrap();

        // Decrypting with a different key should fail
        assert!(encoder2.decrypt("k", &encoded).is_err());
    }

    #[test]
    fn test_missing_key_errors() {
        let encoder = IotEncoder::new();
        assert!(encoder.encrypt("nonexistent", b"data").is_err());
        assert!(encoder.decrypt("nonexistent", "dGVzdA==").is_err());
    }

    #[test]
    fn test_invalid_base64_errors() {
        let encoder = test_encoder();
        assert!(encoder.decrypt("primary", "!!!invalid!!!").is_err());
    }

    #[test]
    fn test_too_short_data_errors() {
        let encoder = test_encoder();
        // 4 bytes is shorter than the 12-byte nonce
        let short = base64::engine::general_purpose::STANDARD.encode(b"test");
        assert!(encoder.decrypt("primary", &short).is_err());
    }

    #[test]
    fn test_key_management() {
        let mut encoder = IotEncoder::new();
        assert_eq!(encoder.key_count(), 0);
        assert!(!encoder.has_key("k1"));

        encoder.add_key("k1".to_string(), [0u8; KEY_SIZE]);
        assert_eq!(encoder.key_count(), 1);
        assert!(encoder.has_key("k1"));

        encoder.add_key("k2".to_string(), [1u8; KEY_SIZE]);
        assert_eq!(encoder.key_count(), 2);

        encoder.remove_key("k1");
        assert_eq!(encoder.key_count(), 1);
        assert!(!encoder.has_key("k1"));
        assert!(encoder.has_key("k2"));
    }

    #[test]
    fn test_from_base64_keys() {
        let key1 = IotEncoder::generate_key_b64();
        let key2 = IotEncoder::generate_key_b64();
        let mut keys = HashMap::new();
        keys.insert("primary".to_string(), key1.clone());
        keys.insert("secondary".to_string(), key2);

        let encoder = IotEncoder::from_base64_keys(&keys).unwrap();
        assert_eq!(encoder.key_count(), 2);
        assert!(encoder.has_key("primary"));
        assert!(encoder.has_key("secondary"));

        // Should be able to encrypt/decrypt
        let encoded = encoder.encrypt("primary", b"test").unwrap();
        let decoded = encoder.decrypt("primary", &encoded).unwrap();
        assert_eq!(decoded, b"test");
    }

    #[test]
    fn test_invalid_base64_key_errors() {
        let mut keys = HashMap::new();
        keys.insert("bad".to_string(), "!!!invalid!!!".to_string());
        assert!(IotEncoder::from_base64_keys(&keys).is_err());
    }

    #[test]
    fn test_wrong_length_key_errors() {
        let mut keys = HashMap::new();
        // 16 bytes instead of 32
        keys.insert(
            "short".to_string(),
            base64::engine::general_purpose::STANDARD.encode([0u8; 16]),
        );
        assert!(IotEncoder::from_base64_keys(&keys).is_err());
    }

    #[test]
    fn test_generate_key_is_32_bytes() {
        let key = IotEncoder::generate_key();
        assert_eq!(key.len(), KEY_SIZE);

        let key_b64 = IotEncoder::generate_key_b64();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(key_b64.as_bytes())
            .unwrap();
        assert_eq!(decoded.len(), KEY_SIZE);
    }

    #[test]
    fn test_large_payload_roundtrip() {
        let encoder = test_encoder();
        // Simulate a large IoT batch (10KB of JSON)
        let mut items = Vec::new();
        for i in 0..500 {
            items.push(serde_json::json!({
                "id": i,
                "value": format!("reading-{}", i),
            }));
        }
        let large_data = serde_json::json!({ "readings": items });

        let encoded = encoder.encrypt_json("primary", &large_data).unwrap();
        let decoded = encoder.decrypt_json("primary", &encoded).unwrap();

        assert_eq!(decoded, large_data);
    }
}
