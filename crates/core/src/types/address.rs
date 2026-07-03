/// Account address – a 20-byte identifier derived from a BLS public key.
///
/// Addresses are used to identify accounts, validators, and proposers
/// throughout the blockchain.
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A 20-byte account address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// Create an address from a 20-byte array.
    pub const fn new(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Create an address from a BLS public key by hashing and truncating.
    /// Takes the SHA-256 hash of the public key bytes and takes the first 20 bytes.
    pub fn from_public_key(pubkey_bytes: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(pubkey_bytes);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[..20]);
        Self(addr)
    }

    /// Returns the raw 20-byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns a hex string representation with "0x" prefix.
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Parse an address from a hex string (with or without "0x" prefix).
    pub fn from_hex(s: &str) -> anyhow::Result<Self> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)?;
        if bytes.len() != 20 {
            anyhow::bail!("Address must be exactly 20 bytes, got {}", bytes.len());
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&bytes);
        Ok(Self(addr))
    }

    /// Check if this is the zero address.
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 20]
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.to_hex())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl FromStr for Address {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Default for Address {
    fn default() -> Self {
        Self::new([0u8; 20])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_from_hex() {
        let addr = Address::from_hex("0x0102030405060708090a0b0c0d0e0f1011121314").unwrap();
        assert_eq!(addr.0[0], 0x01);
        assert_eq!(addr.0[19], 0x14);
    }

    #[test]
    fn test_address_from_public_key() {
        let pubkey_bytes = vec![1u8; 48]; // BLS compressed key size
        let addr = Address::from_public_key(&pubkey_bytes);
        assert!(!addr.is_zero());
    }

    #[test]
    fn test_address_display() {
        let addr = Address::new([1u8; 20]);
        let display = format!("{}", addr);
        assert!(display.starts_with("0x"));
        assert_eq!(display.len(), 42); // "0x" + 40 hex chars
    }
}
