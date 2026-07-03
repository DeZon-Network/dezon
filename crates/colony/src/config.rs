//! Colony configuration — shared across all nodes in a colony.
//!
//! Each Colony is described by a [`ColonyConfig`] that is:
//! - Created by the Colony owner/operator at launch time.
//! - Serialized to YAML and distributed to every node that joins the Colony.
//! - Used by the consensus engine, batch manager, and IoT encoder.
//!
//! The config carries:
//! - Identity: `colony_id`, `name`, `version`
//! - Consensus: `consensus_script` (inline Lua or path to a `.lua` file)
//! - Batching: `batch_size` (tx count trigger) and `batch_interval_secs` (time trigger)
//! - Encoding: `encoding_keys` (map of `key_id → base64-encoded 256-bit key`)
//! - Membership: `staker_mainnet_address`, `allowed_nodes`
//! - Extensibility: `custom_fields` for arbitrary runtime parameters

use anyhow::{bail, Result};
use dezon_core::types::{Address, ColonyId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Consensus script configuration
// ---------------------------------------------------------------------------

/// How the Colony's custom consensus script is specified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum ConsensusScriptConfig {
    /// An inline Lua script embedded directly in the config.
    Inline(String),

    /// A path (relative to the Colony data dir, or absolute) to a `.lua` file.
    Path(String),

    /// Use the built-in round-robin consensus (no custom script).
    Default,
}

impl Default for ConsensusScriptConfig {
    fn default() -> Self {
        Self::Default
    }
}

impl ConsensusScriptConfig {
    /// Returns the inline script source if this is an `Inline` config.
    pub fn inline_source(&self) -> Option<&str> {
        match self {
            Self::Inline(src) => Some(src),
            _ => None,
        }
    }

    /// Returns the script file path if this is a `Path` config.
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::Path(p) => Some(p),
            _ => None,
        }
    }

    /// Returns true if using the built-in default consensus.
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Default)
    }
}

// ---------------------------------------------------------------------------
// Colony configuration
// ---------------------------------------------------------------------------

/// Default batch size: number of transactions that trigger a batch.
pub const DEFAULT_BATCH_SIZE: u32 = 1000;

/// Default batch interval in seconds (30 minutes).
pub const DEFAULT_BATCH_INTERVAL_SECS: u64 = 30 * 60;

/// Default config version.
pub const DEFAULT_CONFIG_VERSION: u32 = 1;

/// Colony configuration — shared across the entire Colony network.
///
/// Serialized as YAML and distributed to every node that joins the Colony.
/// This config drives the consensus engine, batch production, and IoT data
/// encoding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColonyConfig {
    /// Unique Colony identifier (32 bytes).
    pub colony_id: ColonyId,

    /// Human-readable name for the Colony.
    pub name: String,

    /// Config version (incremented on each update by the owner).
    pub version: u32,

    /// Custom consensus script (inline Lua, file path, or built-in default).
    #[serde(default)]
    pub consensus_script: ConsensusScriptConfig,

    /// Number of transactions before a batch is produced (default 1000).
    #[serde(default = "default_batch_size")]
    pub batch_size: u32,

    /// Time-based batch trigger in seconds (default 1800 = 30 minutes).
    #[serde(default = "default_batch_interval")]
    pub batch_interval_secs: u64,

    /// Encoding keys for IoT data: `key_id → base64-encoded key material`.
    ///
    /// Each value should be a base64-encoded 32-byte (256-bit) key suitable
    /// for AES-256-GCM. The `key_id` selects which key is used for a given
    /// transaction (allowing key rotation).
    #[serde(default)]
    pub encoding_keys: HashMap<String, String>,

    /// The mainnet node address that staked to create this Colony.
    pub staker_mainnet_address: Address,

    /// List of node public keys / peer IDs allowed to join this Colony.
    ///
    /// Nodes on this list are auto-approved when they request to join.
    /// Nodes not on this list require manual owner approval.
    #[serde(default)]
    pub allowed_nodes: Vec<String>,

    /// Arbitrary custom runtime fields (extensible).
    #[serde(default)]
    pub custom_fields: HashMap<String, serde_json::Value>,
}

fn default_batch_size() -> u32 {
    DEFAULT_BATCH_SIZE
}

fn default_batch_interval() -> u64 {
    DEFAULT_BATCH_INTERVAL_SECS
}

impl ColonyConfig {
    /// Create a new Colony config with sensible defaults.
    ///
    /// The config starts with:
    /// - Built-in round-robin consensus
    /// - Default batch size (1000) and interval (30 min)
    /// - No encoding keys (owner must add at least one before submitting IoT txs)
    /// - Empty allowed_nodes list
    #[allow(clippy::too_many_arguments)]
    pub fn new(colony_id: ColonyId, name: String, staker: Address) -> Self {
        Self {
            colony_id,
            name,
            version: DEFAULT_CONFIG_VERSION,
            consensus_script: ConsensusScriptConfig::Default,
            batch_size: DEFAULT_BATCH_SIZE,
            batch_interval_secs: DEFAULT_BATCH_INTERVAL_SECS,
            encoding_keys: HashMap::new(),
            staker_mainnet_address: staker,
            allowed_nodes: Vec::new(),
            custom_fields: HashMap::new(),
        }
    }

    /// Serialize the config to a YAML string.
    pub fn to_yaml(&self) -> Result<String> {
        Ok(serde_yaml::to_string(self)?)
    }

    /// Deserialize a config from a YAML string.
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        Ok(serde_yaml::from_str(yaml)?)
    }

    /// Write the config to a file as YAML.
    pub fn save_to_file(&self, path: &std::path::Path) -> Result<()> {
        let yaml = self.to_yaml()?;
        std::fs::write(path, yaml)?;
        Ok(())
    }

    /// Load a config from a YAML file.
    pub fn load_from_file(path: &std::path::Path) -> Result<Self> {
        let yaml = std::fs::read_to_string(path)?;
        Self::from_yaml(&yaml)
    }

    /// Serialize to JSON (alternative format).
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Deserialize from JSON.
    pub fn from_json(json: &str) -> Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    /// Serialize to bytes (JSON, since serde_json::Value is not bincode-compatible).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Deserialize from bytes (JSON).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Check if a node ID is on the allowlist.
    pub fn is_allowed(&self, node_id: &str) -> bool {
        self.allowed_nodes.iter().any(|n| n == node_id)
    }

    /// Add a node to the allowlist.
    pub fn allow_node(&mut self, node_id: String) {
        if !self.is_allowed(&node_id) {
            self.allowed_nodes.push(node_id);
        }
    }

    /// Remove a node from the allowlist.
    pub fn remove_allowed_node(&mut self, node_id: &str) {
        self.allowed_nodes.retain(|n| n != node_id);
    }

    /// Add an encoding key (base64-encoded 32-byte key).
    pub fn add_encoding_key(&mut self, key_id: String, key_b64: String) -> Result<()> {
        // Validate that the key decodes to 32 bytes
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &key_b64)
            .map_err(|e| anyhow::anyhow!("Invalid base64 encoding key: {}", e))?;
        if decoded.len() != 32 {
            bail!(
                "Encoding key must be 32 bytes (256 bits) for AES-256-GCM, got {}",
                decoded.len(),
            );
        }
        self.encoding_keys.insert(key_id, key_b64);
        Ok(())
    }

    /// Get a base64-decoded encoding key by ID (returns 32 raw bytes).
    pub fn get_encoding_key(&self, key_id: &str) -> Result<[u8; 32]> {
        let b64 = self
            .encoding_keys
            .get(key_id)
            .ok_or_else(|| anyhow::anyhow!("Encoding key '{}' not found", key_id))?;
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
            .map_err(|e| anyhow::anyhow!("Invalid base64 encoding key: {}", e))?;
        if decoded.len() != 32 {
            bail!("Encoding key must be 32 bytes, got {}", decoded.len());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        Ok(key)
    }

    /// Bump the config version (called when the owner updates the config).
    pub fn bump_version(&mut self) {
        self.version = self.version.saturating_add(1);
    }

    /// Generate a new random 256-bit encoding key and return its base64 encoding.
    pub fn generate_encoding_key() -> String {
        use rand::rngs::OsRng;
        use rand::RngCore;
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key)
    }
}

impl PartialEq for ColonyConfig {
    fn eq(&self, other: &Self) -> bool {
        // Equality ignores the colony_id field's potential for the same config
        // content — compare all meaningful fields.
        self.colony_id == other.colony_id
            && self.name == other.name
            && self.version == other.version
            && self.consensus_script == other.consensus_script
            && self.batch_size == other.batch_size
            && self.batch_interval_secs == other.batch_interval_secs
            && self.encoding_keys == other.encoding_keys
            && self.staker_mainnet_address == other.staker_mainnet_address
            && self.allowed_nodes == other.allowed_nodes
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> ColonyConfig {
        let cid = ColonyId::from_seed("test-config");
        let staker = Address::new([1u8; 20]);
        ColonyConfig::new(cid, "test-colony".to_string(), staker)
    }

    #[test]
    fn test_default_config() {
        let config = test_config();
        assert_eq!(config.version, DEFAULT_CONFIG_VERSION);
        assert_eq!(config.batch_size, DEFAULT_BATCH_SIZE);
        assert_eq!(config.batch_interval_secs, DEFAULT_BATCH_INTERVAL_SECS);
        assert!(config.consensus_script.is_default());
        assert!(config.encoding_keys.is_empty());
        assert!(config.allowed_nodes.is_empty());
        assert!(config.custom_fields.is_empty());
    }

    #[test]
    fn test_yaml_roundtrip() {
        let mut config = test_config();
        config.batch_size = 500;
        config.batch_interval_secs = 600;
        config.allow_node("node-abc".to_string());
        config
            .add_encoding_key("key-1".to_string(), ColonyConfig::generate_encoding_key())
            .unwrap();

        let yaml = config.to_yaml().unwrap();
        let restored = ColonyConfig::from_yaml(&yaml).unwrap();

        assert_eq!(config, restored);
        assert_eq!(restored.batch_size, 500);
        assert_eq!(restored.batch_interval_secs, 600);
        assert!(restored.is_allowed("node-abc"));
        assert!(restored.encoding_keys.contains_key("key-1"));
    }

    #[test]
    fn test_json_roundtrip() {
        let config = test_config();
        let json = config.to_json().unwrap();
        let restored = ColonyConfig::from_json(&json).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_bytes_roundtrip() {
        let config = test_config();
        let bytes = config.to_bytes();
        let restored = ColonyConfig::from_bytes(&bytes).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_file_roundtrip() {
        let config = test_config();
        let tmp = tempfile::NamedTempFile::new().unwrap();
        config.save_to_file(tmp.path()).unwrap();
        let restored = ColonyConfig::load_from_file(tmp.path()).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_allowlist_management() {
        let mut config = test_config();
        assert!(!config.is_allowed("node-1"));

        config.allow_node("node-1".to_string());
        assert!(config.is_allowed("node-1"));

        // Duplicate add is idempotent
        config.allow_node("node-1".to_string());
        assert_eq!(config.allowed_nodes.len(), 1);

        config.allow_node("node-2".to_string());
        assert_eq!(config.allowed_nodes.len(), 2);

        config.remove_allowed_node("node-1");
        assert!(!config.is_allowed("node-1"));
        assert!(config.is_allowed("node-2"));
    }

    #[test]
    fn test_encoding_key_management() {
        let mut config = test_config();

        let key_b64 = ColonyConfig::generate_encoding_key();
        config
            .add_encoding_key("primary".to_string(), key_b64.clone())
            .unwrap();

        let key = config.get_encoding_key("primary").unwrap();
        assert_eq!(key.len(), 32);

        // Non-existent key
        assert!(config.get_encoding_key("nonexistent").is_err());

        // Invalid base64
        assert!(config
            .add_encoding_key("bad".to_string(), "not-valid-base64!!!".to_string())
            .is_err());

        // Wrong length (16 bytes instead of 32)
        let short_key =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 16]);
        assert!(config
            .add_encoding_key("short".to_string(), short_key)
            .is_err());
    }

    #[test]
    fn test_consensus_script_inline() {
        let mut config = test_config();
        config.consensus_script =
            ConsensusScriptConfig::Inline("function validate_tx() return true end".to_string());
        assert_eq!(
            config.consensus_script.inline_source(),
            Some("function validate_tx() return true end")
        );
        assert!(config.consensus_script.path().is_none());
        assert!(!config.consensus_script.is_default());

        let yaml = config.to_yaml().unwrap();
        let restored = ColonyConfig::from_yaml(&yaml).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_consensus_script_path() {
        let mut config = test_config();
        config.consensus_script = ConsensusScriptConfig::Path("./consensus.lua".to_string());
        assert_eq!(config.consensus_script.path(), Some("./consensus.lua"));
        assert!(config.consensus_script.inline_source().is_none());

        let yaml = config.to_yaml().unwrap();
        let restored = ColonyConfig::from_yaml(&yaml).unwrap();
        assert_eq!(config, restored);
    }

    #[test]
    fn test_version_bump() {
        let mut config = test_config();
        assert_eq!(config.version, 1);
        config.bump_version();
        assert_eq!(config.version, 2);
        config.bump_version();
        assert_eq!(config.version, 3);
    }

    #[test]
    fn test_custom_fields() {
        let mut config = test_config();
        config
            .custom_fields
            .insert("region".to_string(), serde_json::json!("us-east-1"));
        config
            .custom_fields
            .insert("max_devices".to_string(), serde_json::json!(1000));

        let yaml = config.to_yaml().unwrap();
        let restored = ColonyConfig::from_yaml(&yaml).unwrap();
        assert_eq!(
            restored.custom_fields.get("region"),
            Some(&serde_json::json!("us-east-1"))
        );
        assert_eq!(
            restored.custom_fields.get("max_devices"),
            Some(&serde_json::json!(1000))
        );
    }

    #[test]
    fn test_generate_encoding_key_is_32_bytes() {
        let key_b64 = ColonyConfig::generate_encoding_key();
        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &key_b64).unwrap();
        assert_eq!(decoded.len(), 32);
    }
}
