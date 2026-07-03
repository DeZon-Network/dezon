/// Chain and Colony identifier types for multi-chain support.
///
/// The main Dezon chain has `ChainId::Main`. Each Colony (sovereign sub-chain)
/// is identified by a unique `ColonyId` (`[u8; 32]`) and represented as
/// `ChainId::Colony(colony_id)`.
///
/// `ChainParams` stores per-chain configuration (block times, committee size,
/// gas schedule, etc.), allowing Colonies to have independent parameters.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Unique identifier for a chain — either the main Dezon chain or a Colony.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChainId {
    /// The root Dezon chain.
    Main,

    /// A sovereign Colony sub-chain, identified by a 32-byte ID.
    Colony(ColonyId),
}

impl ChainId {
    /// The well-known main chain ID.
    pub const MAIN: Self = Self::Main;

    /// Construct a `ChainId::Colony` from a 32-byte array.
    pub fn colony(id: [u8; 32]) -> Self {
        Self::Colony(ColonyId(id))
    }

    /// Generate a random ColonyId (e.g., for testing).
    #[cfg(feature = "rand")]
    pub fn random_colony() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self::colony(bytes)
    }

    /// Derive a deterministic ColonyId from a seed string (for testing).
    pub fn from_seed(seed: &str) -> Self {
        Self::Colony(ColonyId::from_seed(seed))
    }

    /// Return the raw 32-byte representation.
    ///
    /// For `Main`, returns `[0u8; 32]`.
    /// For `Colony(id)`, returns the Colony's ID.
    pub fn as_bytes(&self) -> [u8; 32] {
        match self {
            Self::Main => [0u8; 32],
            Self::Colony(id) => id.0,
        }
    }

    /// Return true if this is the main chain.
    pub fn is_main(&self) -> bool {
        matches!(self, Self::Main)
    }

    /// Return true if this is a Colony.
    pub fn is_colony(&self) -> bool {
        matches!(self, Self::Colony(_))
    }

    /// Get the inner `ColonyId` if this is a Colony, else `None`.
    pub fn colony_id(&self) -> Option<&ColonyId> {
        match self {
            Self::Colony(id) => Some(id),
            Self::Main => None,
        }
    }

    /// Short hex representation for logging (first 8 bytes).
    pub fn short_display(&self) -> String {
        let bytes = self.as_bytes();
        hex::encode(&bytes[..8]).to_string()
    }
}

impl std::fmt::Display for ChainId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Main => write!(f, "main"),
            Self::Colony(id) => write!(f, "colony:{}", id.short_display()),
        }
    }
}

/// A 32-byte unique identifier for a Colony (sovereign sub-chain).
///
/// Generated when a Colony is launched. Typically derived from a hash of
/// the creator's address, a nonce, and optional metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct ColonyId(pub [u8; 32]);

impl ColonyId {
    /// Create a ColonyId from a raw 32-byte array.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derive a deterministic ColonyId from a seed string (SHA-256).
    /// Used primarily for testing.
    pub fn from_seed(seed: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_COLONY:");
        hasher.update(seed.as_bytes());
        let hash = hasher.finalize();
        let mut id = [0u8; 32];
        id.copy_from_slice(&hash);
        Self(id)
    }

    /// Derive a ColonyId from a creator address and a nonce.
    pub fn derive(creator: &[u8], nonce: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"DEZON_COLONY_DERIVE:");
        hasher.update(creator);
        hasher.update(nonce.to_le_bytes());
        let hash = hasher.finalize();
        let mut id = [0u8; 32];
        id.copy_from_slice(&hash);
        Self(id)
    }

    /// Get the raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Get a mutable reference to the raw bytes.
    pub fn as_bytes_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }

    /// Short hex display (first 8 bytes).
    pub fn short_display(&self) -> String {
        hex::encode(&self.0[..8]).to_string()
    }

    /// Full hex display.
    pub fn hex_display(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for ColonyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.hex_display())
    }
}

/// Per-chain configuration parameters.
///
/// Each chain (main or Colony) has its own `ChainParams`, allowing Colonies
/// to have independent block times, committee sizes, gas schedules, etc.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainParams {
    /// The chain identifier.
    pub chain_id: ChainId,

    /// Human-readable name for the chain.
    pub name: String,

    /// Committee size (number of validators per committee).
    pub committee_size: usize,

    /// Committee rotation interval in blocks.
    pub committee_rotation_interval: u64,

    /// Block timeout in seconds.
    pub block_timeout_secs: u64,

    /// Block reward in base units (u128 with 18 decimals).
    pub block_reward: u128,

    /// Minimum stake required to be a validator (base units).
    pub min_stake: u128,

    /// Cosine similarity threshold for RAG validation.
    pub similarity_threshold: f32,

    /// Agreement ratio for supermajority (e.g., 0.67 for 2/3).
    pub agreement_ratio: f32,

    /// Maximum gas limit for a single transaction.
    pub max_gas_limit: u128,

    /// Base gas price.
    pub base_gas_price: u128,
}

impl ChainParams {
    /// Create the default main chain parameters.
    pub fn main_chain() -> Self {
        Self {
            chain_id: ChainId::Main,
            name: "dezon-main".to_string(),
            committee_size: crate::types::COMMITTEE_SIZE,
            committee_rotation_interval: crate::types::COMMITTEE_ROTATION_INTERVAL,
            block_timeout_secs: crate::types::BLOCK_TIMEOUT_SECS,
            block_reward: 10_000_000_000_000_000_000u128, // 10 tokens with 18 decimals
            min_stake: 1_000_000_000_000_000_000u128,     // 1 token with 18 decimals
            similarity_threshold: crate::types::DEFAULT_SIMILARITY_THRESHOLD,
            agreement_ratio: crate::types::DEFAULT_AGREEMENT_RATIO,
            max_gas_limit: crate::types::MAX_GAS_LIMIT,
            base_gas_price: crate::types::BASE_GAS_PRICE,
        }
    }

    /// Create default parameters for a new Colony.
    ///
    /// Colonies start with smaller committees and can customize params.
    pub fn colony_default(colony_id: ColonyId, name: String) -> Self {
        Self {
            chain_id: ChainId::Colony(colony_id),
            name,
            committee_size: 3, // Smaller default for Colonies
            committee_rotation_interval: 10,
            block_timeout_secs: 5,
            block_reward: 1_000_000_000_000_000_000u128, // 1 token with 18 decimals
            min_stake: 100_000_000_000_000_000u128,      // 0.1 token with 18 decimals
            similarity_threshold: crate::types::DEFAULT_SIMILARITY_THRESHOLD,
            agreement_ratio: crate::types::DEFAULT_AGREEMENT_RATIO,
            max_gas_limit: crate::types::MAX_GAS_LIMIT,
            base_gas_price: crate::types::BASE_GAS_PRICE,
        }
    }

    /// Get the chain ID.
    pub fn chain_id(&self) -> &ChainId {
        &self.chain_id
    }

    /// Check if this is for the main chain.
    pub fn is_main(&self) -> bool {
        self.chain_id.is_main()
    }
}

impl Default for ChainParams {
    fn default() -> Self {
        Self::main_chain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_id_main() {
        let id = ChainId::Main;
        assert!(id.is_main());
        assert!(!id.is_colony());
        assert_eq!(id.as_bytes(), [0u8; 32]);
        assert_eq!(format!("{}", id), "main");
    }

    #[test]
    fn test_chain_id_colony() {
        let id = ChainId::from_seed("test-colony");
        assert!(!id.is_main());
        assert!(id.is_colony());
        assert!(id.colony_id().is_some());
        assert_ne!(id.as_bytes(), [0u8; 32]);
        assert!(format!("{}", id).starts_with("colony:"));
    }

    #[test]
    fn test_chain_id_from_seed_deterministic() {
        let id1 = ChainId::from_seed("deterministic-seed");
        let id2 = ChainId::from_seed("deterministic-seed");
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_chain_id_different_seeds() {
        let id1 = ChainId::from_seed("seed-a");
        let id2 = ChainId::from_seed("seed-b");
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_colony_id_from_seed() {
        let id = ColonyId::from_seed("test");
        assert_eq!(id.as_bytes().len(), 32);
    }

    #[test]
    fn test_colony_id_derive() {
        let addr = [1u8; 20];
        let id1 = ColonyId::derive(&addr, 0);
        let id2 = ColonyId::derive(&addr, 1);
        assert_ne!(id1, id2);

        // Same input = same output
        let id1_again = ColonyId::derive(&addr, 0);
        assert_eq!(id1, id1_again);
    }

    #[test]
    fn test_colony_id_display() {
        let id = ColonyId::from_seed("display-test");
        let hex = format!("{}", id);
        assert_eq!(hex.len(), 64); // 32 bytes = 64 hex chars
    }

    #[test]
    fn test_chain_params_main() {
        let params = ChainParams::main_chain();
        assert!(params.is_main());
        assert_eq!(params.committee_size, 5);
        assert_eq!(params.name, "dezon-main");
    }

    #[test]
    fn test_chain_params_colony() {
        let cid = ColonyId::from_seed("my-colony");
        let params = ChainParams::colony_default(cid, "my-colony".to_string());
        assert!(!params.is_main());
        assert_eq!(params.committee_size, 3); // Smaller default
        assert_eq!(params.name, "my-colony");
        assert!(params.chain_id.colony_id().is_some());
    }

    #[test]
    fn test_chain_params_default_is_main() {
        let params = ChainParams::default();
        assert!(params.is_main());
    }

    #[test]
    fn test_chain_id_short_display() {
        let id = ChainId::Main;
        assert_eq!(id.short_display(), "0000000000000000"); // 8 bytes = 16 hex chars

        let id = ChainId::from_seed("short-test");
        // Should be 16 hex chars (8 bytes)
        assert_eq!(id.short_display().len(), 16);
    }
}
