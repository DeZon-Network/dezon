/// BLS signature wrapper – wraps the raw compressed signature bytes (96 bytes).
///
/// In the `min_pk` variant of BLS12-381:
/// - Public key: 48 bytes (compressed G1)
/// - Signature: 96 bytes (compressed G2)
///
/// Provides serialization, deserialization, and display utilities.
/// Actual signing/verification is handled by the `crypto::bls` module.
use serde::{Deserialize, Serialize};
use std::fmt;

/// A BLS12-381 signature (compressed G2, 96 bytes in min_pk variant).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlsSignature(pub Vec<u8>);

impl BlsSignature {
    /// Create a new BLS signature from raw bytes.
    /// Expects exactly 96 bytes (compressed G2 point in min_pk variant).
    pub fn new(bytes: Vec<u8>) -> anyhow::Result<Self> {
        if bytes.len() != 96 {
            anyhow::bail!(
                "BLS signature must be exactly 96 bytes, got {}",
                bytes.len()
            );
        }
        Ok(Self(bytes))
    }

    /// Create from a fixed-size array.
    pub fn from_array(arr: [u8; 96]) -> Self {
        Self(arr.to_vec())
    }

    /// Returns the raw signature bytes.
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

    /// Check if this is the zero/empty signature.
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl fmt::Debug for BlsSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = self.to_hex();
        let prefix = &hex[..16.min(hex.len())];
        write!(f, "BlsSignature(0x{})", prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_new() {
        let sig = BlsSignature::new(vec![0u8; 96]).unwrap();
        assert!(sig.is_zero());
    }

    #[test]
    fn test_signature_wrong_length() {
        let result = BlsSignature::new(vec![0u8; 48]);
        assert!(result.is_err());
    }
}
