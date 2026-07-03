/// BLS public key wrapper – wraps the raw compressed key bytes (48 bytes).
///
/// Provides serialization, deserialization, and display utilities.
/// Actual signing/verification is handled by the `crypto::bls` module.
use serde::{Deserialize, Serialize};
use std::fmt;

/// A BLS12-381 public key (compressed, 48 bytes).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlsPublicKey(pub Vec<u8>);

impl BlsPublicKey {
    /// Create a new BLS public key from raw bytes.
    /// Expects exactly 48 bytes (compressed G2 point).
    pub fn new(bytes: Vec<u8>) -> anyhow::Result<Self> {
        if bytes.len() != 48 {
            anyhow::bail!(
                "BLS public key must be exactly 48 bytes, got {}",
                bytes.len()
            );
        }
        Ok(Self(bytes))
    }

    /// Create from a fixed-size array.
    pub fn from_array(arr: [u8; 48]) -> Self {
        Self(arr.to_vec())
    }

    /// Returns the raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns a hex string representation.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// Parse from hex string.
    pub fn from_hex(s: &str) -> anyhow::Result<Self> {
        let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s))?;
        Self::new(bytes)
    }
}

impl fmt::Debug for BlsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlsPublicKey(0x{})", &self.to_hex()[..16])
    }
}

impl fmt::Display for BlsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", &self.to_hex()[..16])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_key_new() {
        let key = BlsPublicKey::new(vec![0u8; 48]).unwrap();
        assert_eq!(key.as_bytes().len(), 48);
    }

    #[test]
    fn test_public_key_wrong_length() {
        let result = BlsPublicKey::new(vec![0u8; 32]);
        assert!(result.is_err());
    }
}
