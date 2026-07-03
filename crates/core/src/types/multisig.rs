/// Multisig account types – m-of-n threshold signing for treasury and shared accounts.
///
/// A multisig account is stored in chain state with a set of authorized BLS public
/// keys and a threshold `m` (out of `n` total signers). To transfer tokens from a
/// multisig account, a [`TxType::Multisig`] transaction must carry at least `m`
/// valid BLS signatures from distinct authorized signers, all over the same
/// inner transfer parameters.
///
/// Security properties:
/// - Each signer can sign at most once per transaction (duplicate index rejected).
/// - All signers must be from the authorized set (index-bounded).
/// - Threshold is enforced in `verify_signatures` before any state mutation.
/// - Per-account nonce prevents replay of signed payloads.
use crate::crypto::bls;
use crate::types::Address;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

// ---------------------------------------------------------------------------
// Serde helper for fixed arrays > 32 bytes (serde only implements up to [u8; 32])
// ---------------------------------------------------------------------------

mod serde_bytes48 {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        let bytes: Vec<u8> = Deserialize::deserialize(d)?;
        if bytes.len() != 48 {
            return Err(D::Error::custom(format!(
                "expected 48 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 48];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }
}

/// Wrapper for a 48-byte public key that implements serde Serialize/Deserialize.
/// Necessary because serde only derives impls for arrays up to [u8; 32].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyBytes(pub [u8; 48]);

impl serde::Serialize for PublicKeyBytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serde_bytes48::serialize(&self.0, s)
    }
}

impl<'de> serde::Deserialize<'de> for PublicKeyBytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde_bytes48::deserialize(d).map(PublicKeyBytes)
    }
}

impl From<[u8; 48]> for PublicKeyBytes {
    fn from(val: [u8; 48]) -> Self {
        PublicKeyBytes(val)
    }
}

impl PublicKeyBytes {
    /// Get the inner byte array.
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A single signer's contribution to a multisig transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigSig {
    /// Index into the [`MultisigConfig::signers`] array.
    pub signer_index: usize,

    /// 48-byte BLS signature (compressed G1, min_pk).
    pub signature: Vec<u8>,
}

/// The payload carried inside a [`TxType::Multisig`] transaction.
///
/// This describes the inner transfer (recipient, amount) along with the
/// collected partial signatures from authorized signers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigPayload {
    /// Destination address for the transfer.
    pub inner_recipient: Address,

    /// Amount to transfer (in base units, 18 decimals).
    pub inner_amount: u128,

    /// Nonce for replay protection (must match `MultisigConfig::nonce`).
    pub inner_nonce: u64,

    /// Partial signatures from authorized signers.
    pub signatures: Vec<MultisigSig>,
}

/// Configuration for a multisig account, stored in chain state.
///
/// Created at genesis or (future) via governance. Immutable after creation
/// in the Day 1 design.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigConfig {
    /// The multisig account address (20 bytes).
    pub address: Address,

    /// Authorized signer public keys (N entries, each 48-byte compressed G2).
    pub signers: Vec<PublicKeyBytes>,

    /// Number of signatures required (M in M-of-N).
    pub threshold: usize,

    /// Current nonce — incremented after each executed multisig transaction.
    pub nonce: u64,
}

// ---------------------------------------------------------------------------
// Canonical byte serialization (for signing)
// ---------------------------------------------------------------------------

impl MultisigPayload {
    /// Serialize the inner transfer parameters (excluding signatures) to bytes.
    ///
    /// This is the "message" that each signer signs over. It includes everything
    /// needed to uniquely identify the intended transfer, but not the signatures
    /// themselves (so the hash is stable before signatures are collected).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(20 + 16 + 8);
        buf.extend_from_slice(self.inner_recipient.as_bytes());
        buf.extend_from_slice(&self.inner_amount.to_le_bytes());
        buf.extend_from_slice(&self.inner_nonce.to_le_bytes());
        buf
    }

    /// Serialize the full payload including signatures for inclusion in the
    /// transaction's `signing_hash`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = self.signing_bytes();
        buf.push(self.signatures.len() as u8); // sig count (u8, max 255 signers)
        for sig in &self.signatures {
            buf.extend_from_slice(&(sig.signer_index as u32).to_le_bytes());
            buf.push(sig.signature.len() as u8);
            buf.extend_from_slice(&sig.signature);
        }
        buf
    }
}

// ---------------------------------------------------------------------------
// MultisigConfig methods
// ---------------------------------------------------------------------------

impl MultisigConfig {
    /// Check whether a public key belongs to the authorized signer set.
    pub fn is_signer(&self, pubkey: &[u8; 48]) -> bool {
        self.signers.iter().any(|s| &s.0 == pubkey)
    }

    /// Verify that the collected signatures meet the threshold.
    ///
    /// Each signature is verified against the signer's public key at
    /// `signer_index`. Returns `Ok(())` if at least `threshold` valid,
    /// distinct-signer signatures are present.
    ///
    /// Errors:
    /// - Signer index out of range.
    /// - Duplicate signer index.
    /// - Invalid BLS signature.
    /// - Fewer valid signatures than the threshold.
    pub fn verify_signatures(&self, message: &[u8], sigs: &[MultisigSig]) -> Result<()> {
        if sigs.is_empty() {
            bail!("No signatures provided");
        }

        let mut seen_indices = HashSet::with_capacity(sigs.len());
        let mut valid_count = 0usize;

        for sig in sigs {
            // Check for duplicate signer
            if !seen_indices.insert(sig.signer_index) {
                bail!("Duplicate signer at index {}", sig.signer_index);
            }

            // Check signer index is in range
            let signer_pk = self.signers.get(sig.signer_index).ok_or_else(|| {
                anyhow::anyhow!(
                    "Signer index {} out of range ({} signers)",
                    sig.signer_index,
                    self.signers.len()
                )
            })?;

            // Verify BLS signature
            let valid = bls::verify_signature(message, &sig.signature, &signer_pk.0)?;
            if !valid {
                bail!("Invalid BLS signature from signer {}", sig.signer_index);
            }

            valid_count += 1;
        }

        if valid_count < self.threshold {
            bail!(
                "Insufficient signatures: got {}, need {}",
                valid_count,
                self.threshold
            );
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_config(n: usize, threshold: usize) -> MultisigConfig {
        let mut signers = Vec::with_capacity(n);
        for i in 0..n {
            let kp = bls::BlsKeyPair::generate_from_seed(&[i as u8; 32]).unwrap();
            let mut pk = [0u8; 48];
            pk.copy_from_slice(kp.public_key_bytes());
            signers.push(PublicKeyBytes(pk));
        }
        MultisigConfig {
            address: Address::new([0u8; 20]),
            signers,
            threshold,
            nonce: 0,
        }
    }

    fn generate_signer_keys(n: usize) -> Vec<bls::BlsKeyPair> {
        (0..n)
            .map(|i| bls::BlsKeyPair::generate_from_seed(&[i as u8; 32]).unwrap())
            .collect()
    }

    #[test]
    fn test_multisig_config_creation() {
        let config = make_test_config(7, 5);
        assert_eq!(config.signers.len(), 7);
        assert_eq!(config.threshold, 5);
        assert_eq!(config.nonce, 0);
    }

    #[test]
    fn test_is_signer() {
        let keys = generate_signer_keys(3);
        let mut pk = [0u8; 48];
        pk.copy_from_slice(keys[0].public_key_bytes());

        let config = MultisigConfig {
            address: Address::new([0u8; 20]),
            signers: vec![PublicKeyBytes(pk)],
            threshold: 1,
            nonce: 0,
        };

        assert!(config.is_signer(&pk));

        let mut wrong_pk = [0u8; 48];
        wrong_pk.copy_from_slice(keys[1].public_key_bytes());
        assert!(!config.is_signer(&wrong_pk));
    }

    #[test]
    fn test_verify_signatures_exact_threshold() {
        let config = make_test_config(7, 5);
        let keys = generate_signer_keys(7);
        let message = b"test message for multisig";

        let sigs: Vec<MultisigSig> = (0..5)
            .map(|i| MultisigSig {
                signer_index: i,
                signature: keys[i].sign(message).unwrap(),
            })
            .collect();

        assert!(config.verify_signatures(message, &sigs).is_ok());
    }

    #[test]
    fn test_verify_signatures_below_threshold() {
        let config = make_test_config(7, 5);
        let keys = generate_signer_keys(7);
        let message = b"test message for multisig";

        let sigs: Vec<MultisigSig> = (0..4)
            .map(|i| MultisigSig {
                signer_index: i,
                signature: keys[i].sign(message).unwrap(),
            })
            .collect();

        let err = config.verify_signatures(message, &sigs).unwrap_err();
        assert!(err.to_string().contains("Insufficient signatures"));
    }

    #[test]
    fn test_verify_signatures_unauthorized_signer() {
        let config = make_test_config(3, 2);
        let keys = generate_signer_keys(3);
        let message = b"test message";

        let sigs = vec![
            MultisigSig {
                signer_index: 0,
                signature: keys[0].sign(message).unwrap(),
            },
            MultisigSig {
                signer_index: 99, // out of range
                signature: keys[1].sign(message).unwrap(),
            },
        ];

        let err = config.verify_signatures(message, &sigs).unwrap_err();
        assert!(err.to_string().contains("out of range"));
    }

    #[test]
    fn test_verify_signatures_invalid_signature() {
        let config = make_test_config(3, 2);
        let keys = generate_signer_keys(3);
        let message = b"test message";

        let sigs = vec![
            MultisigSig {
                signer_index: 0,
                signature: keys[0].sign(message).unwrap(),
            },
            MultisigSig {
                signer_index: 1,
                signature: vec![0u8; 48], // invalid signature
            },
        ];

        let err = config.verify_signatures(message, &sigs).unwrap_err();
        assert!(err.to_string().contains("Invalid BLS signature"));
    }

    #[test]
    fn test_verify_signatures_duplicate_signer() {
        let config = make_test_config(3, 2);
        let keys = generate_signer_keys(3);
        let message = b"test message";

        let sig = keys[0].sign(message).unwrap();
        let sigs = vec![
            MultisigSig {
                signer_index: 0,
                signature: sig.clone(),
            },
            MultisigSig {
                signer_index: 0, // duplicate!
                signature: sig,
            },
        ];

        let err = config.verify_signatures(message, &sigs).unwrap_err();
        assert!(err.to_string().contains("Duplicate signer"));
    }

    #[test]
    fn test_multisig_payload_signing_bytes_deterministic() {
        let payload = MultisigPayload {
            inner_recipient: Address::new([1u8; 20]),
            inner_amount: 1_000_000_000_000_000_000u128,
            inner_nonce: 42,
            signatures: vec![],
        };

        let bytes1 = payload.signing_bytes();
        let bytes2 = payload.signing_bytes();
        assert_eq!(bytes1, bytes2);
        assert_eq!(bytes1.len(), 44); // 20 + 16 + 8
    }

    #[test]
    fn test_verify_no_signatures() {
        let config = make_test_config(3, 2);
        let err = config.verify_signatures(b"msg", &[]).unwrap_err();
        assert!(err.to_string().contains("No signatures"));
    }
}
