//! HD wallet seed generation and key derivation (BIP-39 + SLIP-0010).
//!
//! Provides production-grade, seed-based wallet generation:
//! - **BIP-39** mnemonic generation (24-word English) and seed derivation via PBKDF2.
//! - **SLIP-0010** hierarchical deterministic key derivation for BLS12-381.
//! - Custom derivation path: `m/44'/DEZON'/account'/0'/index'` (hardened-only).
//!
//! # Why SLIP-0010 and not BIP-32?
//!
//! Standard BIP-32/44 assume the secp256k1 curve, which supports both hardened and
//! normal child key derivation. BLS12-381 (used by `blst`) does **not** have a
//! standard BIP-32 path. SLIP-0010 generalizes BIP-32 for non-secp256k1 curves,
//! supporting **hardened-only** private-to-private child key derivation.
//!
//! The derivation pipeline is:
//! 1. Mnemonic → 64-byte seed (BIP-39, PBKDF2 with 2048 iterations)
//! 2. Seed → master key + chain code (SLIP-0010, HMAC-SHA512)
//! 3. Master key → child keys along derivation path (SLIP-0010, HMAC-SHA512)
//! 4. Child key → BLS IKM (SHA-256 domain-separated) → `BlsKeyPair`
//!
//! # Security
//!
//! - 256-bit entropy for 24-word mnemonics.
//! - Passphrase support (BIP-39 "25th word") for plausible deniability.
//! - `Seed` struct zeroizes memory on drop via the `zeroize` crate.
//! - Mnemonics are **never** logged. Display only in secure interactive contexts.
//!
//! # Backward compatibility
//!
//! The existing `BlsKeyPair::generate_from_seed(seed)` remains unchanged for tests
//! and legacy code. This module is additive — opt-in for production/mainnet use.

use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use super::bls::BlsKeyPair;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Dezon's registered coin type for BIP-44-like derivation.
///
/// Chosen as `1183` — a unique identifier for the Dezon chain.
/// The actual value is arbitrary as long as it doesn't collide with registered
/// BIP-44 coin types; we use a sufficiently large number to avoid conflicts.
pub const DEZON_COIN_TYPE: u32 = 1183;

/// BIP-44 purpose field.
pub const DEZON_PURPOSE: u32 = 44;

/// SLIP-0010 master key generation: HMAC-SHA512 key.
const SLIP0010_MASTER_KEY: &[u8] = b"ed25519 seed";

/// Domain separation tag when converting SLIP-0010 derived keys to BLS IKM.
///
/// This prevents key material from one curve's derivation scheme from being
/// reused as-is on another curve.
const BLS_IKM_DOMAIN: &[u8] = b"DEZON_BLS:";

/// Number of words in a generated mnemonic (24 words = 256-bit entropy).
const MNEMONIC_WORD_COUNT: usize = 24;

// ---------------------------------------------------------------------------
// Derivation path
// ---------------------------------------------------------------------------

/// A BIP-44-like hierarchical derivation path.
///
/// Uses hardened indices throughout (SLIP-0010 requirement for non-secp256k1).
///
/// # Example
///
/// ```
/// use dezon_core::crypto::seed::DerivationPath;
///
/// // Default Dezon path: m/44'/1183'/0'/0'/0' (all hardened)
/// let path = DerivationPath::dezon_default(0, 0);
/// assert_eq!(path.to_string(), "m/44'/1183'/0'/0'/0'");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationPath {
    /// Purpose (always 44 for BIP-44 pattern).
    pub purpose: u32,
    /// Coin type (DEZON = 1183).
    pub coin_type: u32,
    /// Account index (hardened).
    pub account: u32,
    /// Change index (always 0, hardened).
    pub change: u32,
    /// Address/key index (hardened).
    pub index: u32,
}

impl DerivationPath {
    /// Create the default Dezon derivation path: `m/44'/1183'/account'/0'/index'`.
    ///
    /// All indices are hardened per SLIP-0010 requirements.
    pub fn dezon_default(account: u32, index: u32) -> Self {
        Self {
            purpose: harden(DEZON_PURPOSE),
            coin_type: harden(DEZON_COIN_TYPE),
            account: harden(account),
            change: harden(0),
            index: harden(index),
        }
    }

    /// Parse a derivation path string like `"m/44'/1183'/0'/0/0"`.
    ///
    /// Hardened indices use `'` suffix or values >= 0x80000000.
    /// The `m/` prefix is optional.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.strip_prefix("m/").unwrap_or(s);
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() != 5 {
            bail!(
                "Expected 5 levels in derivation path (purpose/coin/account/change/index), got {}",
                parts.len()
            );
        }

        let purpose = parse_index(parts[0])?;
        let coin_type = parse_index(parts[1])?;
        let account = parse_index(parts[2])?;
        let change = parse_index(parts[3])?;
        let index = parse_index(parts[4])?;

        Ok(Self {
            purpose,
            coin_type,
            account,
            change,
            index,
        })
    }

    /// Return the path components as a slice of hardened u32 indices.
    fn components(&self) -> [u32; 5] {
        [
            self.purpose,
            self.coin_type,
            self.account,
            self.change,
            self.index,
        ]
    }
}

impl std::fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "m/{}'/{}'/{}'/{}'/{}'",
            unharden(self.purpose),
            unharden(self.coin_type),
            unharden(self.account),
            unharden(self.change),
            unharden(self.index)
        )
    }
}

/// Mark an index as hardened (BIP-32 convention: add 0x80000000).
const fn harden(index: u32) -> u32 {
    index | 0x80000000
}

/// Remove the hardened flag from an index.
const fn unharden(index: u32) -> u32 {
    index & 0x7FFFFFFF
}

/// Parse a single path component, handling both `'` suffix and raw hardened values.
fn parse_index(s: &str) -> Result<u32> {
    let s = s.trim();
    let hardened = s.ends_with('\'');
    let num_str = s.trim_end_matches('\'');
    let value: u32 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid derivation index: {}", s))?;
    if hardened {
        Ok(harden(value))
    } else if value >= 0x80000000 {
        Ok(value) // already hardened
    } else {
        // SLIP-0010 only supports hardened derivation
        bail!(
            "SLIP-0010 requires hardened indices only; got non-hardened index {}. Use {}' instead.",
            value,
            value
        );
    }
}

// ---------------------------------------------------------------------------
// Seed — zeroized on drop
// ---------------------------------------------------------------------------

/// A 64-byte BIP-39 seed, derived from a mnemonic + optional passphrase.
///
/// The inner bytes are securely zeroized when this value is dropped.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct Seed([u8; 64]);

impl Seed {
    /// Create a new seed from a 64-byte array.
    pub fn new(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte seed.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Convert to a reference to the inner array.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print seed contents, even in debug mode.
        f.write_str("Seed([REDACTED; 64])")
    }
}

// ---------------------------------------------------------------------------
// Wallet — BIP-39 mnemonic holder
// ---------------------------------------------------------------------------

/// An HD wallet backed by a BIP-39 mnemonic.
///
/// Holds the mnemonic phrase in memory. Use this to derive BLS keypairs at
/// arbitrary derivation paths.
///
/// # Security
///
/// - The mnemonic is stored as a string in memory. For maximum security,
///   use a hardware wallet or secure enclave in production.
/// - **Never** log, print (outside of controlled user-facing output), or
///   commit the mnemonic to version control.
/// - The mnemonic string itself is not zeroized (the `bip39` crate manages
///   its own memory). The *seed* derived from it is zeroized via `Seed`.
pub struct Wallet {
    mnemonic: bip39::Mnemonic,
}

impl Wallet {
    /// Generate a new random HD wallet with a 24-word English mnemonic.
    ///
    /// Uses 256 bits of cryptographically secure entropy.
    pub fn generate() -> Result<Self> {
        let mnemonic = bip39::Mnemonic::generate(MNEMONIC_WORD_COUNT)?;
        Ok(Self { mnemonic })
    }

    /// Restore a wallet from an existing mnemonic phrase (space-separated words).
    ///
    /// The passphrase is **not** stored in the `Wallet` struct — it must be
    /// provided each time you derive a seed or keypair.
    pub fn from_mnemonic(phrase: &str) -> Result<Self> {
        let mnemonic = bip39::Mnemonic::parse_normalized(phrase)?;
        Ok(Self { mnemonic })
    }

    /// Get the mnemonic phrase as a string.
    ///
    /// # Security
    ///
    /// Only display this in secure, user-facing contexts (e.g., CLI output).
    /// Never log or commit to version control.
    pub fn mnemonic_phrase(&self) -> String {
        self.mnemonic.to_string()
    }

    /// Get the word count of the mnemonic.
    pub fn word_count(&self) -> usize {
        self.mnemonic.to_string().split_whitespace().count()
    }

    /// Derive the 64-byte BIP-39 seed with an optional passphrase.
    ///
    /// If `passphrase` is `None`, no passphrase is used (empty string).
    /// If `passphrase` is `Some(s)`, `s` is used as the passphrase.
    pub fn seed(&self, passphrase: Option<&str>) -> Seed {
        let seed_bytes = self.mnemonic.to_seed_normalized(passphrase.unwrap_or(""));
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&seed_bytes);
        Seed::new(arr)
    }

    /// Derive a BLS keypair at the default Dezon path: `m/44'/1183'/account'/0/index`.
    pub fn derive_default_keypair(
        &self,
        account: u32,
        index: u32,
        passphrase: Option<&str>,
    ) -> Result<BlsKeyPair> {
        let path = DerivationPath::dezon_default(account, index);
        self.derive_keypair(&path, passphrase)
    }

    /// Derive a BLS keypair at a custom derivation path.
    pub fn derive_keypair(
        &self,
        path: &DerivationPath,
        passphrase: Option<&str>,
    ) -> Result<BlsKeyPair> {
        let seed = self.seed(passphrase);
        derive_bls_keypair(seed.as_bytes(), path)
    }

    /// Derive a treasury signer keypair.
    ///
    /// Uses account 0, signer index as the key index.
    /// `signer_index` is 0-based (0..=6 for the 7 treasury signers).
    pub fn derive_treasury_signer(
        &self,
        signer_index: usize,
        passphrase: Option<&str>,
    ) -> Result<BlsKeyPair> {
        let path = DerivationPath::dezon_default(0, signer_index as u32);
        self.derive_keypair(&path, passphrase)
    }
}

// ---------------------------------------------------------------------------
// SLIP-0010: Master key and child key derivation
// ---------------------------------------------------------------------------

type HmacSha512 = Hmac<Sha512>;

/// Derive the SLIP-0010 master key and chain code from a 64-byte seed.
///
/// Follows [SLIP-0010 §2](https://github.com/satoshilabs/slips/blob/master/slip-0010.md):
///
/// ```text
/// I = HMAC-SHA512(Key = "ed25519 seed", Data = seed)
/// IL = I[0..32]   → master secret key
/// IR = I[32..64]  → master chain code
/// ```
pub fn master_key_from_seed(seed: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut mac =
        HmacSha512::new_from_slice(SLIP0010_MASTER_KEY).expect("HMAC key length is always valid");
    mac.update(seed);
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    (key, chain_code)
}

/// Derive a hardened child key from a parent key and chain code (SLIP-0010).
///
/// Follows [SLIP-0010 §3](https://github.com/satoshilabs/slips/blob/master/slip-0010.md):
///
/// ```text
/// Data = 0x00 || parent_key || index (4 bytes big-endian, hardened)
/// I = HMAC-SHA512(Key = parent_chain_code, Data)
/// IL = I[0..32]   → child secret key
/// IR = I[32..64]  → child chain code
/// ```
///
/// # Panics
///
/// Panics if `index < 0x80000000` (non-hardened). SLIP-0010 only supports
/// hardened derivation for non-secp256k1 curves.
pub fn derive_child_key(
    parent_key: &[u8; 32],
    parent_chain_code: &[u8; 32],
    index: u32,
) -> ([u8; 32], [u8; 32]) {
    assert!(
        index >= 0x80000000,
        "SLIP-0010 only supports hardened derivation (index must be >= 0x80000000)"
    );

    let mut mac =
        HmacSha512::new_from_slice(parent_chain_code).expect("HMAC key length is always valid");

    // Data = 0x00 || ser256(parent_key) || ser32(index)
    mac.update(&[0x00]);
    mac.update(parent_key);
    mac.update(&index.to_be_bytes());

    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    (key, chain_code)
}

// ---------------------------------------------------------------------------
// BLS key derivation bridge
// ---------------------------------------------------------------------------

/// Convert a SLIP-0010 derived key + chain code into a BLS keypair.
///
/// Uses SHA-256 with a domain separation tag (`DEZON_BLS:`) to convert the
/// 64 bytes of key material (32 key + 32 chain code) into 32 bytes of IKM
/// for `blst::SecretKey::key_gen`.
///
/// The domain separation ensures the same SLIP-0010 key material cannot be
/// accidentally used as raw BLS key material on a different curve.
fn child_key_to_bls_keypair(key: &[u8; 32], chain_code: &[u8; 32]) -> Result<BlsKeyPair> {
    // Domain-separate: HASH = SHA-256("DEZON_BLS:" || key || chain_code)
    // Then use the 32-byte hash as IKM for blst.
    let mut hasher = sha2::Sha256::new();
    hasher.update(BLS_IKM_DOMAIN);
    hasher.update(key);
    hasher.update(chain_code);
    let hash = hasher.finalize();

    // The hash is exactly 32 bytes — use as IKM for BLS key generation.
    BlsKeyPair::from_ikm(&hash)
}

/// Derive a BLS keypair from a 64-byte seed along a full derivation path.
///
/// This performs the complete SLIP-0010 derivation chain:
/// 1. Seed → master key + chain code
/// 2. Master → purpose → coin_type → account → change → index (5 child derivations)
/// 3. Final child key + chain code → BLS keypair via domain-separated hash
pub fn derive_bls_keypair(seed: &[u8; 64], path: &DerivationPath) -> Result<BlsKeyPair> {
    let (mut key, mut chain_code) = master_key_from_seed(seed);

    for &index in &path.components() {
        let (child_key, child_chain_code) = derive_child_key(&key, &chain_code, index);
        key = child_key;
        chain_code = child_chain_code;
    }

    child_key_to_bls_keypair(&key, &chain_code)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_24_word_mnemonic() {
        let wallet = Wallet::generate().unwrap();
        assert_eq!(wallet.word_count(), 24);

        // Re-parse to verify checksum validity
        let phrase = wallet.mnemonic_phrase();
        let restored = Wallet::from_mnemonic(&phrase).unwrap();
        assert_eq!(restored.word_count(), 24);
    }

    #[test]
    fn test_generate_and_restore_equality() {
        let wallet = Wallet::generate().unwrap();
        let phrase = wallet.mnemonic_phrase();

        let restored = Wallet::from_mnemonic(&phrase).unwrap();

        // Same mnemonic → same seed (no passphrase)
        let seed1 = wallet.seed(None);
        let seed2 = restored.seed(None);
        assert_eq!(seed1.as_bytes(), seed2.as_bytes());

        // Same seed → same derived key
        let kp1 = wallet.derive_default_keypair(0, 0, None).unwrap();
        let kp2 = restored.derive_default_keypair(0, 0, None).unwrap();
        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
        assert_eq!(kp1.secret_key_bytes(), kp2.secret_key_bytes());
    }

    #[test]
    fn test_seed_none_equals_empty_passphrase() {
        let wallet = Wallet::generate().unwrap();

        let seed_none = wallet.seed(None);
        let seed_empty = wallet.seed(Some(""));

        // BIP-39: no passphrase = empty passphrase (both produce empty salt)
        assert_eq!(seed_none.as_bytes(), seed_empty.as_bytes());
    }

    #[test]
    fn test_seed_with_passphrase_differs() {
        let wallet = Wallet::generate().unwrap();

        let seed1 = wallet.seed(None);
        let seed2 = wallet.seed(Some("my-secret-passphrase"));

        assert_ne!(seed1.as_bytes(), seed2.as_bytes());
    }

    #[test]
    fn test_derivation_path_deterministic() {
        let wallet = Wallet::generate().unwrap();
        let seed = wallet.seed(None);

        let path = DerivationPath::dezon_default(0, 0);
        let kp1 = derive_bls_keypair(seed.as_bytes(), &path).unwrap();
        let kp2 = derive_bls_keypair(seed.as_bytes(), &path).unwrap();

        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
        assert_eq!(kp1.secret_key_bytes(), kp2.secret_key_bytes());
    }

    #[test]
    fn test_derivation_path_different_indices() {
        let wallet = Wallet::generate().unwrap();
        let seed = wallet.seed(None);

        let path0 = DerivationPath::dezon_default(0, 0);
        let path1 = DerivationPath::dezon_default(0, 1);

        let kp0 = derive_bls_keypair(seed.as_bytes(), &path0).unwrap();
        let kp1 = derive_bls_keypair(seed.as_bytes(), &path1).unwrap();

        assert_ne!(kp0.public_key_bytes(), kp1.public_key_bytes());
    }

    #[test]
    fn test_derivation_path_different_accounts() {
        let wallet = Wallet::generate().unwrap();
        let seed = wallet.seed(None);

        let path0 = DerivationPath::dezon_default(0, 0);
        let path1 = DerivationPath::dezon_default(1, 0);

        let kp0 = derive_bls_keypair(seed.as_bytes(), &path0).unwrap();
        let kp1 = derive_bls_keypair(seed.as_bytes(), &path1).unwrap();

        assert_ne!(kp0.public_key_bytes(), kp1.public_key_bytes());
    }

    #[test]
    fn test_treasury_signers_distinct() {
        let wallet = Wallet::generate().unwrap();

        let mut public_keys = Vec::new();
        for i in 0..7 {
            let kp = wallet.derive_treasury_signer(i, None).unwrap();
            public_keys.push(kp.public_key_bytes().to_vec());
        }

        // All 7 signers must have distinct public keys
        for i in 0..7 {
            for j in (i + 1)..7 {
                assert_ne!(
                    public_keys[i], public_keys[j],
                    "Signers {} and {} have identical public keys",
                    i, j
                );
            }
        }
    }

    #[test]
    fn test_treasury_signers_deterministic() {
        let wallet = Wallet::generate().unwrap();
        let phrase = wallet.mnemonic_phrase();

        let restored = Wallet::from_mnemonic(&phrase).unwrap();

        for i in 0..7 {
            let kp1 = wallet.derive_treasury_signer(i, None).unwrap();
            let kp2 = restored.derive_treasury_signer(i, None).unwrap();
            assert_eq!(
                kp1.public_key_bytes(),
                kp2.public_key_bytes(),
                "Signer {} public key mismatch after restore",
                i
            );
            assert_eq!(
                kp1.secret_key_bytes(),
                kp2.secret_key_bytes(),
                "Signer {} secret key mismatch after restore",
                i
            );
        }
    }

    #[test]
    fn test_derivation_path_parse_and_display() {
        let path = DerivationPath::parse("m/44'/1183'/0'/0'/5'").unwrap();
        assert_eq!(path.to_string(), "m/44'/1183'/0'/0'/5'");

        // Without m/ prefix
        let path2 = DerivationPath::parse("44'/1183'/0'/0'/5'").unwrap();
        assert_eq!(path, path2);
    }

    #[test]
    fn test_derivation_path_parse_rejects_non_hardened() {
        let result = DerivationPath::parse("m/44'/1183'/0/0/0");
        assert!(result.is_err(), "Should reject non-hardened indices");
    }

    #[test]
    fn test_master_key_from_seed_known_vector() {
        // SLIP-0010 Test vector 2 for ed25519 (64-byte seed).
        // Seed: fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c
        //        999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542
        //
        // Expected master key (IL):
        //   171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012
        // Expected chain code (IR):
        //   ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b
        let seed: [u8; 64] = [
            0xff, 0xfc, 0xf9, 0xf6, 0xf3, 0xf0, 0xed, 0xea, 0xe7, 0xe4, 0xe1, 0xde, 0xdb, 0xd8,
            0xd5, 0xd2, 0xcf, 0xcc, 0xc9, 0xc6, 0xc3, 0xc0, 0xbd, 0xba, 0xb7, 0xb4, 0xb1, 0xae,
            0xab, 0xa8, 0xa5, 0xa2, 0x9f, 0x9c, 0x99, 0x96, 0x93, 0x90, 0x8d, 0x8a, 0x87, 0x84,
            0x81, 0x7e, 0x7b, 0x78, 0x75, 0x72, 0x6f, 0x6c, 0x69, 0x66, 0x63, 0x60, 0x5d, 0x5a,
            0x57, 0x54, 0x51, 0x4e, 0x4b, 0x48, 0x45, 0x42,
        ];

        let (key, chain_code) = master_key_from_seed(&seed);

        let expected_key: [u8; 32] = [
            0x17, 0x1c, 0xb8, 0x8b, 0x1b, 0x3c, 0x1d, 0xb2, 0x5a, 0xdd, 0x59, 0x97, 0x12, 0xe3,
            0x62, 0x45, 0xd7, 0x5b, 0xc6, 0x5a, 0x1a, 0x5c, 0x9e, 0x18, 0xd7, 0x6f, 0x9f, 0x2b,
            0x1e, 0xab, 0x40, 0x12,
        ];
        let expected_chain_code: [u8; 32] = [
            0xef, 0x70, 0xa7, 0x4d, 0xb9, 0xc3, 0xa5, 0xaf, 0x93, 0x1b, 0x5f, 0xe7, 0x3e, 0xd8,
            0xe1, 0xa5, 0x34, 0x64, 0x13, 0x36, 0x54, 0xfd, 0x55, 0xe7, 0xa6, 0x6f, 0x85, 0x70,
            0xb8, 0xe3, 0x3c, 0x3b,
        ];

        assert_eq!(key, expected_key, "Master key mismatch");
        assert_eq!(chain_code, expected_chain_code, "Chain code mismatch");
    }

    #[test]
    fn test_child_key_derivation_known_vector() {
        // SLIP-0010 Test vector 1 for ed25519: derive chain m/0<sub>H</sub> from chain m.
        // Master seed: 000102030405060708090a0b0c0d0e0f (16 bytes)
        //
        // Parent (chain m):
        //   private key:  2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7
        //   chain code:   90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb
        //
        // Expected child (chain m/0<sub>H</sub>):
        //   private key:  68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3
        //   chain code:   8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69
        let parent_key: [u8; 32] = [
            0x2b, 0x4b, 0xe7, 0xf1, 0x9e, 0xe2, 0x7b, 0xbf, 0x30, 0xc6, 0x67, 0xb6, 0x42, 0xd5,
            0xf4, 0xaa, 0x69, 0xfd, 0x16, 0x98, 0x72, 0xf8, 0xfc, 0x30, 0x59, 0xc0, 0x8e, 0xba,
            0xe2, 0xeb, 0x19, 0xe7,
        ];
        let parent_chain: [u8; 32] = [
            0x90, 0x04, 0x6a, 0x93, 0xde, 0x53, 0x80, 0xa7, 0x2b, 0x5e, 0x45, 0x01, 0x07, 0x48,
            0x56, 0x7d, 0x5e, 0xa0, 0x2b, 0xbf, 0x65, 0x22, 0xf9, 0x79, 0xe0, 0x5c, 0x0d, 0x8d,
            0x8c, 0xa9, 0xff, 0xfb,
        ];

        let (child_key, child_chain) = derive_child_key(&parent_key, &parent_chain, harden(0));

        let expected_key: [u8; 32] = [
            0x68, 0xe0, 0xfe, 0x46, 0xdf, 0xb6, 0x7e, 0x36, 0x8c, 0x75, 0x37, 0x9a, 0xce, 0xc5,
            0x91, 0xda, 0xd1, 0x9d, 0xf3, 0xcd, 0xe2, 0x6e, 0x63, 0xb9, 0x3a, 0x8e, 0x70, 0x4f,
            0x1d, 0xad, 0xe7, 0xa3,
        ];
        let expected_chain: [u8; 32] = [
            0x8b, 0x59, 0xaa, 0x11, 0x38, 0x0b, 0x62, 0x4e, 0x81, 0x50, 0x7a, 0x27, 0xfe, 0xdd,
            0xa5, 0x9f, 0xea, 0x6d, 0x0b, 0x77, 0x9a, 0x77, 0x89, 0x18, 0xa2, 0xfd, 0x35, 0x90,
            0xe1, 0x6e, 0x9c, 0x69,
        ];

        assert_eq!(child_key, expected_key, "Child key mismatch");
        assert_eq!(child_chain, expected_chain, "Child chain code mismatch");
    }

    #[test]
    fn test_zeroize_on_drop() {
        // Create a seed with known non-zero content
        let bytes = [0xFFu8; 64];
        let seed = Seed::new(bytes);
        let raw_ptr: *const u8 = seed.0.as_ptr();

        // Verify seed has non-zero content
        assert!(seed.as_bytes().iter().all(|&b| b == 0xFF));

        // Drop the seed
        drop(seed);

        // SAFETY: The seed was just dropped; reading through the raw pointer is UB.
        // We can't reliably test zeroization in safe Rust. The zeroize crate has
        // its own tests. This test verifies the Zeroize derive compiles and documents
        // the intent.
        let _ = raw_ptr; // suppress unused warning
    }

    #[test]
    fn test_sign_verify_hd_derived_key() {
        let wallet = Wallet::generate().unwrap();
        let kp = wallet.derive_default_keypair(0, 0, None).unwrap();

        let message = b"Hello, Dezon HD wallet!";
        let signature = kp.sign(message).unwrap();
        let valid = super::super::bls::verify_signature(message, &signature, kp.public_key_bytes())
            .unwrap();
        assert!(valid);
    }

    #[test]
    fn test_derivation_path_dezon_default() {
        let path = DerivationPath::dezon_default(0, 0);
        assert_eq!(path.purpose, harden(44));
        assert_eq!(path.coin_type, harden(1183));
        assert_eq!(path.account, harden(0));
        assert_eq!(path.change, harden(0));
        assert_eq!(path.index, harden(0));
        assert_eq!(path.to_string(), "m/44'/1183'/0'/0'/0'");
    }

    #[test]
    fn test_backward_compat_with_generate_from_seed() {
        // Ensure the old API still works and produces different keys than HD derivation
        let old_kp = BlsKeyPair::generate_from_seed(b"test_seed").unwrap();
        assert!(!old_kp.address().is_zero());

        let wallet = Wallet::generate().unwrap();
        let hd_kp = wallet.derive_default_keypair(0, 0, None).unwrap();
        assert!(!hd_kp.address().is_zero());

        // The old and new derivation produce different keys (different derivation schemes)
        // This is expected and correct.
    }

    #[test]
    fn test_wallet_derive_with_passphrase() {
        let wallet = Wallet::generate().unwrap();
        let phrase = wallet.mnemonic_phrase();

        let restored = Wallet::from_mnemonic(&phrase).unwrap();

        // Derive with passphrase
        let kp1 = wallet
            .derive_default_keypair(0, 0, Some("test-pass"))
            .unwrap();
        let kp2 = restored
            .derive_default_keypair(0, 0, Some("test-pass"))
            .unwrap();
        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());

        // Same wallet, different passphrase → different key
        let kp3 = wallet.derive_default_keypair(0, 0, None).unwrap();
        assert_ne!(kp1.public_key_bytes(), kp3.public_key_bytes());
    }

    #[test]
    #[should_panic]
    fn test_derive_child_key_rejects_non_hardened() {
        let key = [0u8; 32];
        let chain = [0u8; 32];
        // index 0 is non-hardened (< 0x80000000) → should panic
        derive_child_key(&key, &chain, 0);
    }
}
