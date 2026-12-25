use crate::chain::state::State;
/// Genesis block creation.
///
/// Initializes the blockchain with a genesis block containing:
/// - Initial token distribution (faucet accounts for testing)
/// - Treasury multisig account (5-of-7, 1B DEZ)
/// - Test faucet for local development
/// - Default configuration parameters
/// - Empty committee state
///
/// All amounts use u128 with 18 decimal places:
/// 1 token = 10^18 base units (wei-like).
use crate::chain::store::ChainStore;
#[cfg(any(test, feature = "test-fixtures"))]
use crate::crypto::bls::BlsKeyPair;
use crate::crypto::seed::Wallet;
use crate::types::{Address, Block, BlockHeader, MultisigConfig, PublicKeyBytes};
use anyhow::{bail, ensure, Result};

/// Byte prefix for u128-encoded values in state storage.
const U128_PREFIX: u8 = 0x02;

/// Number of treasury signers (N in 5-of-7).
pub const TREASURY_SIGNER_COUNT: usize = 7;

/// Treasury signature threshold (M in 5-of-7).
pub const TREASURY_THRESHOLD: usize = 5;

/// Treasury token allocation: 1,000,000,000 DEZ (1B tokens with 18 decimals).
pub const TREASURY_AMOUNT: u128 = 1_000_000_000_000_000_000_000_000_000u128; // 10^27

/// Initial token distribution for test/faucet accounts.
/// Each entry is (seed_for_address, amount_in_base_units).
///
/// With 18 decimals: 1M tokens = 1_000_000 * 10^18 = 10^24 base units.
const GENESIS_DISTRIBUTIONS: &[(&str, u128)] = &[
    // 1,000,000 tokens (10^24 base units with 18 decimals)
    ("faucet_account_1", 1_000_000_000_000_000_000_000_000u128),
    ("faucet_account_2", 1_000_000_000_000_000_000_000_000u128),
    // 500,000 tokens (5 * 10^23 base units)
    ("faucet_account_3", 500_000_000_000_000_000_000_000u128),
    // 10,000 tokens for local testing
    ("faucet_test", 10_000_000_000_000_000_000u128),
];

/// Helper to encode a u128 value with the U128_PREFIX byte for state storage.
fn encode_u128(value: u128) -> [u8; 17] {
    let mut buf = [0u8; 17];
    buf[0] = U128_PREFIX;
    buf[1..17].copy_from_slice(&value.to_le_bytes());
    buf
}

/// Generate the genesis block and initialize state.
///
/// Creates:
/// 1. The genesis block (height 0, no transactions)
/// 2. Initial account balances from GENESIS_DISTRIBUTIONS (u128 with 18 decimals)
/// 3. Treasury multisig account (5-of-7, 1B DEZ)
/// 4. Total supply tracking
/// 5. Initial VRF seed
///
/// `treasury` names the treasury account and its signers. Production chains
/// pass public keys that each signer generated on their own machine; see
/// [`validate_treasury_config`].
pub fn create_genesis(store: &ChainStore, treasury: &MultisigConfig) -> Result<(Block, State)> {
    validate_treasury_config(treasury)?;

    // Create genesis block
    let mut header = BlockHeader::genesis();
    header.state_root = [0u8; 32];
    header.committee_root = [0u8; 32];

    // Initial VRF seed (from a well-known constant for reproducibility)
    header.vrf_seed = [
        0x53, 0x55, 0x4D, 0x45, 0x52, 0x5F, 0x47, 0x45, 0x4E, 0x45, 0x53, 0x49, 0x53, 0x5F, 0x53,
        0x45, 0x45, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]; // "DEZON_GENESIS_SEED" padded

    let block = Block::new(header, Vec::new());

    let state = State::new(store.clone());

    // Distribute initial tokens using u128 encoding.
    let mut total_supply: u128 = 0;

    // Create treasury multisig account (5-of-7)
    let treasury_config = treasury.clone();
    let treasury_addr = treasury_config.address;
    //println!("Treasury Address: {}", treasury_addr);
    //for signer in &treasury_config.signers {
    //let address = Address::from_public_key(signer.as_bytes());
    //println!("Signer Address: {}", address);
    //}

    // Store multisig config in state
    let mut multisig_key = Vec::with_capacity(9 + 20);
    multisig_key.extend_from_slice(b"multisig:");
    multisig_key.extend_from_slice(treasury_addr.as_bytes());
    let multisig_bytes = bincode::serialize(&treasury_config)?;
    store.put_state(&multisig_key, &multisig_bytes)?;
    // Record which account is the treasury so a Colony chain can reuse the
    // same signers without a second copy of the public-key file.
    store.put_state(b"treasury_address", treasury_addr.as_bytes())?;

    // Mint 1B DEZ to the treasury
    let mut treasury_balance_key = Vec::with_capacity(8 + 20);
    treasury_balance_key.extend_from_slice(b"balance:");
    treasury_balance_key.extend_from_slice(treasury_addr.as_bytes());
    store.put_state(&treasury_balance_key, &encode_u128(TREASURY_AMOUNT))?;
    total_supply = total_supply.saturating_add(TREASURY_AMOUNT);

    // Set total supply
    store.put_state(b"total_supply", &encode_u128(total_supply))?;

    // Store genesis block
    store.put_block(&block)?;
    store.set_latest_height(0)?;
    store.set_genesis_hash(&block.hash)?;

    Ok((block, state))
}

/// Check that a treasury configuration is a well-formed 5-of-7 multisig.
///
/// Requires the fixed [`TREASURY_SIGNER_COUNT`] signers and
/// [`TREASURY_THRESHOLD`] threshold, seven distinct keys, a valid BLS public
/// key for every signer, a fresh nonce, and a treasury address that is not
/// derived from one of the signer keys.
pub fn validate_treasury_config(config: &MultisigConfig) -> Result<()> {
    ensure!(
        config.signers.len() == TREASURY_SIGNER_COUNT,
        "treasury needs {} signers, got {}",
        TREASURY_SIGNER_COUNT,
        config.signers.len()
    );
    ensure!(
        config.threshold == TREASURY_THRESHOLD,
        "treasury threshold must be {}, got {}",
        TREASURY_THRESHOLD,
        config.threshold
    );
    ensure!(config.nonce == 0, "treasury nonce must start at 0");
    let mut seen = std::collections::BTreeSet::new();
    for signer in &config.signers {
        blst::min_pk::PublicKey::key_validate(signer.as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid treasury signer key: {e:?}"))?;
        ensure!(seen.insert(signer.0), "duplicate treasury signer");
        if Address::from_public_key(signer.as_bytes()) == config.address {
            bail!("treasury address must differ from every signer address");
        }
    }
    Ok(())
}

/// Derive a genesis address from a seed string.
/// Uses SHA-256 of the seed and takes the first 20 bytes.
pub fn genesis_address(seed: &str) -> Address {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"DEZON_GENESIS:");
    hasher.update(seed.as_bytes());
    let hash = hasher.finalize();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[..20]);
    Address::new(addr)
}

/// Get the faucet addresses and their initial balances (u128).
pub fn genesis_accounts() -> Vec<(Address, u128)> {
    GENESIS_DISTRIBUTIONS
        .iter()
        .map(|(seed, amount)| (genesis_address(seed), *amount))
        .collect()
}

/// Get the deterministic treasury multisig configuration for genesis.
///
/// Test fixture only. Anyone can derive these keys from the source code, so a
/// chain created with this configuration has no treasury security.
///
/// Generates 7 signer keypairs from seeds `"treasury_signer_1"` through
/// `"treasury_signer_7"`. The treasury address is derived from seed `"treasury"`.
///
/// Returns the `MultisigConfig` with 5-of-7 threshold.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn treasury_genesis_config() -> MultisigConfig {
    let treasury_address = genesis_address("treasury");

    let mut signers = Vec::with_capacity(TREASURY_SIGNER_COUNT);
    for i in 0..TREASURY_SIGNER_COUNT {
        let seed = format!("treasury_signer_{}", i + 1);
        let kp = BlsKeyPair::generate_from_seed(seed.as_bytes()).unwrap();
        let mut pk = [0u8; 48];
        pk.copy_from_slice(kp.public_key_bytes());
        signers.push(PublicKeyBytes(pk));
    }

    MultisigConfig {
        address: treasury_address,
        signers,
        threshold: TREASURY_THRESHOLD,
        nonce: 0,
    }
}

/// Generate the treasury multisig configuration from an HD wallet mnemonic.
///
/// This is the **production** path for mainnet: derive all 7 treasury signers
/// from a BIP-39 mnemonic via SLIP-0010, rather than from hardcoded seeds.
///
/// Each signer is derived at `m/44'/1183'/0'/0/N` where N is the 0-based
/// signer index. The treasury address is derived from the first signer's
/// public key (ensuring it matches what `Address::from_public_key` produces).
///
/// # Arguments
///
/// * `wallet` - The HD wallet containing the mnemonic.
/// * `passphrase` - Optional BIP-39 passphrase (the "25th word").
///
/// # Example (mainnet key generation)
///
/// ```ignore
/// use dezon_core::crypto::seed::Wallet;
///
/// // From a secure config file or environment variable:
/// let wallet = Wallet::from_mnemonic(&mnemonic)?;
/// let treasury_config = treasury_genesis_config_from_wallet(&wallet, None)?;
/// ```
pub fn treasury_genesis_config_from_wallet(
    wallet: &Wallet,
    passphrase: Option<&str>,
) -> Result<MultisigConfig> {
    // Derive first signer to get the treasury address
    let first_kp = wallet.derive_treasury_signer(0, passphrase)?;
    let treasury_address = first_kp.address();

    let mut signers = Vec::with_capacity(TREASURY_SIGNER_COUNT);
    for i in 0..TREASURY_SIGNER_COUNT {
        let kp = wallet.derive_treasury_signer(i, passphrase)?;
        let mut pk = [0u8; 48];
        pk.copy_from_slice(kp.public_key_bytes());
        signers.push(PublicKeyBytes(pk));
    }

    Ok(MultisigConfig {
        address: treasury_address,
        signers,
        threshold: TREASURY_THRESHOLD,
        nonce: 0,
    })
}

/// Generate a treasury signer keypair from its 1-based index (1..=7).
///
/// Useful for testing and tooling — each signer's key is deterministic from
/// the seed `"treasury_signer_N"`. Test fixture only: the seeds are public.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn treasury_signer_keypair(index: usize) -> BlsKeyPair {
    assert!(
        (1..=TREASURY_SIGNER_COUNT).contains(&index),
        "Treasury signer index must be 1..=7"
    );
    let seed = format!("treasury_signer_{}", index);
    BlsKeyPair::generate_from_seed(seed.as_bytes())
        .unwrap_or_else(|_| panic!("Failed to generate treasury signer key from seed: {}", seed))
}

/// Get the treasury address (deterministic from seed "treasury").
/// Test fixture only; production treasuries use the address in their config.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn treasury_address() -> Address {
    genesis_address("treasury")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_genesis_creation() {
        let tmp = TempDir::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();

        let (block, state) = create_genesis(&store, &treasury_genesis_config()).unwrap();

        assert!(block.is_genesis());
        assert_eq!(block.height(), 0);
        assert!(block.transactions.is_empty());

        // Verify treasury has 1B tokens
        let treasury_addr = treasury_address();
        let treasury_balance = state.get_balance(&treasury_addr).unwrap();
        assert_eq!(treasury_balance, TREASURY_AMOUNT);

        // Verify treasury multisig config exists
        let config = state.get_multisig(&treasury_addr).unwrap();
        assert!(config.is_some());
        let config = config.unwrap();
        assert_eq!(config.signers.len(), 7);
        assert_eq!(config.threshold, 5);
        assert_eq!(config.nonce, 0);

        // Verify total supply (2.5M + 10K + 1B)
        let total = state.total_supply().unwrap();
        assert!(total > 0);
        let expected_total: u128 = TREASURY_AMOUNT; // treasury
        assert_eq!(total, expected_total);
    }

    #[test]
    fn test_genesis_one_million_tokens_fits() {
        // Verify that 1M tokens with 18 decimals fits in u128
        let one_million: u128 = 1_000_000_000_000_000_000_000_000u128;
        assert!(one_million > u64::MAX as u128);
    }

    #[test]
    fn test_genesis_address_deterministic() {
        let addr1 = genesis_address("test_seed");
        let addr2 = genesis_address("test_seed");
        let addr3 = genesis_address("different_seed");

        assert_eq!(addr1, addr2);
        assert_ne!(addr1, addr3);
    }

    #[test]
    fn test_treasury_signer_keys_deterministic() {
        // Generating the same signer key twice should produce identical keys
        let kp1 = treasury_signer_keypair(1);
        let kp2 = treasury_signer_keypair(1);
        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
        assert_eq!(kp1.secret_key_bytes(), kp2.secret_key_bytes());
    }

    #[test]
    fn test_treasury_config_signers_match_keys() {
        let config = treasury_genesis_config();
        for i in 0..7 {
            let kp = treasury_signer_keypair(i + 1);
            let mut expected_pk = [0u8; 48];
            expected_pk.copy_from_slice(kp.public_key_bytes());
            assert_eq!(config.signers[i].0, expected_pk);
        }
    }

    #[test]
    #[should_panic]
    fn test_treasury_signer_invalid_index() {
        treasury_signer_keypair(0); // should panic
    }

    #[test]
    fn test_treasury_config_validation_rejects_bad_configs() {
        let good = treasury_genesis_config();
        validate_treasury_config(&good).unwrap();

        let mut six = good.clone();
        six.signers.pop();
        assert!(validate_treasury_config(&six).is_err());

        let mut threshold = good.clone();
        threshold.threshold = 4;
        assert!(validate_treasury_config(&threshold).is_err());

        let mut duplicate = good.clone();
        duplicate.signers[1] = duplicate.signers[0];
        assert!(validate_treasury_config(&duplicate).is_err());

        let mut invalid = good.clone();
        invalid.signers[2] = PublicKeyBytes([0xff; 48]);
        assert!(validate_treasury_config(&invalid).is_err());

        let mut signer_address = good.clone();
        signer_address.address = Address::from_public_key(good.signers[0].as_bytes());
        assert!(validate_treasury_config(&signer_address).is_err());

        let tmp = TempDir::new().unwrap();
        let store = ChainStore::open(tmp.path()).unwrap();
        assert!(create_genesis(&store, &threshold).is_err());
        assert!(store.genesis_hash().unwrap().is_none());
    }
}
