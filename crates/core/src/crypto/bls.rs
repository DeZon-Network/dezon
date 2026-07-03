//! BLS signature operations using the `blst` crate (high-level min_pk API).
//!
//! Provides:
//! - Key generation (BLS12-381 keypair)
//! - Message signing
//! - Signature verification
//! - Multi-signature aggregation
//! - Proof-of-possession (PoP)
//!
//! Uses the minimal-pubkey-size variant for efficiency:
//! - Public key: 48 bytes (compressed G2)
//! - Signature: 48 bytes (compressed G1)
//!
//! # Security note
//!
//! Aggregation here assumes all signers sign the *same* message (which is how
//! Dezon uses it: committee members each sign the same block/proposal hash).
//! For aggregation across distinct messages, use [`verify_aggregate_signatures_multi`],
//! which falls back to per-signature verification (correct but not batched).

use anyhow::{bail, Result};
use blst::min_pk::{PublicKey, SecretKey, Signature};
use blst::BLST_ERROR;
use zeroize::Zeroize;

/// DST (domain separation tag) for hashing to the curve when signing.
///
/// This is the standard BLS_SIG_BLS12381G2_XOF:SHAKE-256_SSWU_RO_NUL_ scheme,
/// matching the minimal-pubkey-size variant (G1 signatures).
const DST_SIGN: &[u8] = b"BLS_SIG_BLS12381G2_XOF:SHAKE-256_SSWU_RO_NUL_";

/// DST for proof-of-possession signing (distinct scheme to prevent rogue-key attacks).
#[allow(dead_code)]
const DST_POP: &[u8] = b"BLS_POP_BLS12381G2_XOF:SHAKE-256_SSWU_RO_NUL_";

/// Length of a serialized BLS public key (compressed G1 in min_pk variant).
pub const PUBKEY_LENGTH: usize = 48;

/// Length of a serialized BLS signature (compressed G2 in min_pk variant).
pub const SIG_LENGTH: usize = 96;

/// Length of a serialized BLS secret key.
pub const SECRET_KEY_LENGTH: usize = 32;

/// A BLS keypair (secret key + public key), stored as raw compressed bytes.
#[derive(Clone)]
pub struct BlsKeyPair {
    /// The secret key (32 bytes).
    secret_key: [u8; SECRET_KEY_LENGTH],
    /// The public key (48 bytes, compressed G2).
    public_key: [u8; PUBKEY_LENGTH],
}

impl BlsKeyPair {
    /// Generate a new random BLS keypair using the system's cryptographic RNG.
    pub fn generate() -> Result<Self> {
        let mut ikm = [0u8; 32];
        fill_random(&mut ikm)?;
        Self::from_ikm(&ikm)
    }

    /// Generate a keypair from a deterministic seed (for testing).
    ///
    /// The seed is hashed to produce 32 bytes of key material.
    pub fn generate_from_seed(seed: &[u8]) -> Result<Self> {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(seed);
        let hash = hasher.finalize();
        Self::from_ikm(&hash)
    }

    pub(crate) fn from_ikm(ikm: &[u8]) -> Result<Self> {
        if ikm.len() < 32 {
            bail!("key material must be at least 32 bytes");
        }
        let sk = SecretKey::key_gen(ikm, b"")
            .map_err(|e| anyhow::anyhow!("BLS key generation failed: {:?}", e))?;
        let pk = sk.sk_to_pk();
        let pk_bytes = pk.compress();
        let sk_bytes = sk.to_bytes();

        let mut secret_key = [0u8; SECRET_KEY_LENGTH];
        secret_key.copy_from_slice(&sk_bytes[..SECRET_KEY_LENGTH]);

        Ok(Self {
            secret_key,
            public_key: pk_bytes,
        })
    }

    /// Get the public key bytes (48 bytes, compressed G2).
    pub fn public_key_bytes(&self) -> &[u8; PUBKEY_LENGTH] {
        &self.public_key
    }

    /// Get the secret key bytes (32 bytes).
    pub fn secret_key_bytes(&self) -> &[u8; SECRET_KEY_LENGTH] {
        &self.secret_key
    }

    /// Sign a message with this keypair.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_message(message, &self.secret_key)
    }

    /// Sign a proof-of-possession over this keypair's own public key.
    pub fn sign_pop(&self) -> Result<Vec<u8>> {
        self.sign(&self.public_key)
    }

    /// Derive the address from the public key.
    pub fn address(&self) -> crate::types::Address {
        crate::types::Address::from_public_key(&self.public_key)
    }

    /// Serialize the keypair to bytes (sk || pk).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(SECRET_KEY_LENGTH + PUBKEY_LENGTH);
        buf.extend_from_slice(&self.secret_key);
        buf.extend_from_slice(&self.public_key);
        buf
    }

    /// Deserialize a keypair from bytes (sk || pk).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_LENGTH + PUBKEY_LENGTH {
            bail!(
                "Keypair bytes must be {} bytes, got {}",
                SECRET_KEY_LENGTH + PUBKEY_LENGTH,
                bytes.len()
            );
        }
        let mut secret_key = [0u8; SECRET_KEY_LENGTH];
        let mut public_key = [0u8; PUBKEY_LENGTH];
        secret_key.copy_from_slice(&bytes[..SECRET_KEY_LENGTH]);
        public_key.copy_from_slice(&bytes[SECRET_KEY_LENGTH..]);
        Ok(Self {
            secret_key,
            public_key,
        })
    }
}

impl Drop for BlsKeyPair {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

/// Fill a buffer with cryptographically secure random bytes from the OS.
fn fill_random(buf: &mut [u8]) -> Result<()> {
    // `getrandom` is pulled transitively; use it directly to avoid depending
    // on the `rand` crate's full RNG machinery.
    getrandom::getrandom(buf).map_err(|e| anyhow::anyhow!("OS random generation failed: {}", e))
}

/// Reconstruct a [`SecretKey`] from raw bytes.
fn secret_key_from_bytes(sk_bytes: &[u8; SECRET_KEY_LENGTH]) -> Result<SecretKey> {
    SecretKey::from_bytes(sk_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid BLS secret key bytes: {:?}", e))
}

/// Sign a message with a BLS secret key.
pub fn sign_message(message: &[u8], secret_key: &[u8; SECRET_KEY_LENGTH]) -> Result<Vec<u8>> {
    let sk = secret_key_from_bytes(secret_key)?;
    let sig = sk.sign(message, DST_SIGN, &[]);
    Ok(sig.compress().to_vec())
}

/// Verify a BLS signature against a message and public key.
pub fn verify_signature(message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool> {
    let sig = Signature::from_bytes(signature)
        .map_err(|e| anyhow::anyhow!("Invalid BLS signature bytes: {:?}", e))?;
    let pk = PublicKey::from_bytes(public_key)
        .map_err(|e| anyhow::anyhow!("Invalid BLS public key bytes: {:?}", e))?;

    let err = sig.verify(false, message, DST_SIGN, &[], &pk, true);
    Ok(err == BLST_ERROR::BLST_SUCCESS)
}

/// Verify a proof-of-possession signature over a public key.
#[allow(dead_code)]
pub fn verify_pop(public_key: &[u8], pop_signature: &[u8]) -> Result<bool> {
    let sig = Signature::from_bytes(pop_signature)
        .map_err(|e| anyhow::anyhow!("Invalid PoP signature: {:?}", e))?;
    let pk = PublicKey::from_bytes(public_key)
        .map_err(|e| anyhow::anyhow!("Invalid public key for PoP: {:?}", e))?;
    let err = sig.verify(false, public_key, DST_POP, &[], &pk, true);
    Ok(err == BLST_ERROR::BLST_SUCCESS)
}

/// Aggregate multiple BLS signatures into a single aggregate signature.
///
/// **Important**: All signers must have signed the *same* message. Callers
/// must verify individual signatures (or use proof-of-possession) BEFORE
/// aggregation to prevent rogue-key attacks.
pub fn aggregate_signatures(signatures: &[Vec<u8>]) -> Result<Vec<u8>> {
    if signatures.is_empty() {
        bail!("Cannot aggregate empty signature list");
    }

    let sig_refs: Vec<Signature> = signatures
        .iter()
        .enumerate()
        .map(|(i, s)| {
            Signature::from_bytes(s)
                .map_err(|e| anyhow::anyhow!("Invalid BLS signature at index {}: {:?}", i, e))
        })
        .collect::<Result<Vec<_>>>()?;
    let sig_refs: Vec<&Signature> = sig_refs.iter().collect();

    let agg = blst::min_pk::AggregateSignature::aggregate(&sig_refs, false)
        .map_err(|e| anyhow::anyhow!("Failed to aggregate signatures: {:?}", e))?;
    Ok(agg.to_signature().compress().to_vec())
}

/// Aggregate multiple public keys into a single aggregate public key.
pub fn aggregate_public_keys(public_keys: &[Vec<u8>]) -> Result<Vec<u8>> {
    if public_keys.is_empty() {
        bail!("Cannot aggregate empty public key list");
    }

    let pk_refs: Vec<PublicKey> = public_keys
        .iter()
        .enumerate()
        .map(|(i, pk)| {
            PublicKey::from_bytes(pk)
                .map_err(|e| anyhow::anyhow!("Invalid BLS public key at index {}: {:?}", i, e))
        })
        .collect::<Result<Vec<_>>>()?;
    let pk_refs: Vec<&PublicKey> = pk_refs.iter().collect();

    let agg = blst::min_pk::AggregatePublicKey::aggregate(&pk_refs, true)
        .map_err(|e| anyhow::anyhow!("Failed to aggregate public keys: {:?}", e))?;
    Ok(agg.to_public_key().compress().to_vec())
}

/// Verify an aggregate BLS signature against a message and the aggregate public key.
///
/// This assumes all signers signed the *same* `message`.
pub fn verify_aggregate_signature(
    message: &[u8],
    aggregate_signature: &[u8],
    aggregate_public_key: &[u8],
) -> Result<bool> {
    let sig = Signature::from_bytes(aggregate_signature)
        .map_err(|e| anyhow::anyhow!("Invalid aggregate signature: {:?}", e))?;
    let pk = PublicKey::from_bytes(aggregate_public_key)
        .map_err(|e| anyhow::anyhow!("Invalid aggregate public key: {:?}", e))?;
    let err = sig.verify(false, message, DST_SIGN, &[], &pk, true);
    Ok(err == BLST_ERROR::BLST_SUCCESS)
}

/// Verify a set of (possibly) distinct-signature aggregates.
///
/// Falls back to per-signature verification (correct but not batched). A future
/// upgrade can use `Signature::aggregate_verify` for true batch verification.
pub fn verify_aggregate_signatures_multi(
    signatures: &[Vec<u8>],
    public_keys: &[Vec<u8>],
    messages: &[Vec<u8>],
) -> Result<bool> {
    if signatures.len() != public_keys.len() || signatures.len() != messages.len() {
        bail!("Signatures, public keys, and messages must have equal length");
    }
    if signatures.is_empty() {
        bail!("Empty input lists");
    }

    for (i, sig) in signatures.iter().enumerate() {
        let valid = verify_signature(&messages[i], sig, &public_keys[i])?;
        if !valid {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen_and_sign_verify() {
        let kp = BlsKeyPair::generate_from_seed(b"test seed for keygen").unwrap();
        let message = b"Hello, Dezon blockchain!";
        let signature = kp.sign(message).unwrap();
        let valid = verify_signature(message, &signature, kp.public_key_bytes()).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_wrong_message_fails() {
        let kp = BlsKeyPair::generate_from_seed(b"another seed").unwrap();
        let signature = kp.sign(b"correct message").unwrap();
        let valid = verify_signature(b"wrong message", &signature, kp.public_key_bytes()).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_aggregate_signatures() {
        let kp1 = BlsKeyPair::generate_from_seed(b"seed1").unwrap();
        let kp2 = BlsKeyPair::generate_from_seed(b"seed2").unwrap();
        let kp3 = BlsKeyPair::generate_from_seed(b"seed3").unwrap();

        let message = b"Common message to sign";
        let sig1 = kp1.sign(message).unwrap();
        let sig2 = kp2.sign(message).unwrap();
        let sig3 = kp3.sign(message).unwrap();

        let agg_sig = aggregate_signatures(&[sig1, sig2, sig3]).unwrap();
        assert_eq!(agg_sig.len(), SIG_LENGTH);

        let agg_pk = aggregate_public_keys(&[
            kp1.public_key_bytes().to_vec(),
            kp2.public_key_bytes().to_vec(),
            kp3.public_key_bytes().to_vec(),
        ])
        .unwrap();

        let valid = verify_aggregate_signature(message, &agg_sig, &agg_pk).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_keypair_serialization_roundtrip() {
        let kp = BlsKeyPair::generate_from_seed(b"roundtrip test").unwrap();
        let bytes = kp.to_bytes();
        let restored = BlsKeyPair::from_bytes(&bytes).unwrap();
        assert_eq!(kp.public_key_bytes(), restored.public_key_bytes());
        assert_eq!(kp.secret_key_bytes(), restored.secret_key_bytes());
    }

    #[test]
    fn test_address_derivation() {
        let kp1 = BlsKeyPair::generate_from_seed(b"addr_test1").unwrap();
        let kp2 = BlsKeyPair::generate_from_seed(b"addr_test2").unwrap();
        assert_ne!(kp1.address(), kp2.address());
        assert!(!kp1.address().is_zero());
    }
}
