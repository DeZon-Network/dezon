/// Node configuration types.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The type of node to run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum NodeType {
    /// Light node: minimal RAG, last 100 blocks only, no staking.
    Light,
    /// Full node: complete chain, full RAG validation, no committee.
    Full,
    /// Validator node: full + staking + committee participation.
    Validator,
}

impl std::fmt::Display for NodeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Light => write!(f, "light"),
            Self::Full => write!(f, "full"),
            Self::Validator => write!(f, "validator"),
        }
    }
}

impl std::str::FromStr for NodeType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "light" => Ok(Self::Light),
            "full" => Ok(Self::Full),
            "validator" => Ok(Self::Validator),
            other => anyhow::bail!(
                "Unknown node type: '{}'. Expected: light, full, validator",
                other
            ),
        }
    }
}

/// Complete node configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Type of node to run.
    pub node_type: NodeType,

    /// Port to listen on for P2P connections.
    pub port: u16,

    /// Port for the local HTTP API (proposal submission, status).
    pub api_port: u16,

    /// Bootstrap peer multiaddresses.
    pub peers: Vec<String>,

    /// HTTP endpoint URL for embedding API (e.g., Ollama /api/embed).
    pub embedding_endpoint: String,

    /// HTTP endpoint URL for text generation API (e.g., Ollama /api/generate).
    pub generation_endpoint: String,

    /// Qdrant server URL.
    pub qdrant_url: String,

    /// Qdrant collection name for the knowledge base.
    pub qdrant_collection: String,

    /// Path to the RocksDB data directory.
    pub data_dir: PathBuf,

    /// Path to the knowledge base documents directory.
    pub kb_dir: PathBuf,

    /// Default embedding dimensions (used for validation).
    pub embedding_dims: usize,

    /// Cosine similarity threshold for RAG validation.
    pub similarity_threshold: f32,

    /// Committee size (number of validators per committee).
    pub committee_size: usize,

    /// Committee rotation interval in blocks.
    pub committee_rotation_interval: u64,

    /// Block timeout in seconds.
    pub block_timeout_secs: u64,

    /// Key file path (for wallet keypair).
    pub key_file: PathBuf,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node_type: NodeType::Full,
            port: 7000,
            api_port: 8000,
            peers: Vec::new(),
            embedding_endpoint: "http://localhost:11434/api/embed".to_string(),
            generation_endpoint: "http://localhost:11434/api/generate".to_string(),
            qdrant_url: "http://localhost:6333".to_string(),
            qdrant_collection: "dezon_kb".to_string(),
            data_dir: PathBuf::from("./data"),
            kb_dir: PathBuf::from("./kb"),
            embedding_dims: 384,
            similarity_threshold: crate::types::DEFAULT_SIMILARITY_THRESHOLD,
            committee_size: crate::types::COMMITTEE_SIZE,
            committee_rotation_interval: crate::types::COMMITTEE_ROTATION_INTERVAL,
            block_timeout_secs: crate::types::BLOCK_TIMEOUT_SECS,
            key_file: PathBuf::from("key.json"),
        }
    }
}

impl NodeConfig {
    /// Create a config for a light node.
    pub fn light(port: u16) -> Self {
        Self {
            node_type: NodeType::Light,
            port,
            data_dir: PathBuf::from(format!("./data/light_{}", port)),
            ..Default::default()
        }
    }

    /// Create a config for a full node.
    pub fn full(port: u16) -> Self {
        Self {
            node_type: NodeType::Full,
            port,
            data_dir: PathBuf::from(format!("./data/full_{}", port)),
            ..Default::default()
        }
    }

    /// Create a config for a validator node.
    pub fn validator(port: u16) -> Self {
        Self {
            node_type: NodeType::Validator,
            port,
            data_dir: PathBuf::from(format!("./data/validator_{}", port)),
            ..Default::default()
        }
    }

    /// Load configuration from a JSON file.
    pub fn from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: Self = serde_json::from_str(&content)?;
        Ok(config)
    }

    /// Save configuration to a JSON file.
    pub fn save_to_file(&self, path: &std::path::Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    /// Check if this is a light node.
    pub fn is_light(&self) -> bool {
        self.node_type == NodeType::Light
    }

    /// Check if this is a validator node.
    pub fn is_validator(&self) -> bool {
        self.node_type == NodeType::Validator
    }

    /// Check if this is a full node.
    pub fn is_full(&self) -> bool {
        self.node_type == NodeType::Full
    }

    /// Ensure all required directories exist.
    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        if self.kb_dir.exists() {
            std::fs::create_dir_all(&self.kb_dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_type_parsing() {
        assert_eq!("light".parse::<NodeType>().unwrap(), NodeType::Light);
        assert_eq!("full".parse::<NodeType>().unwrap(), NodeType::Full);
        assert_eq!(
            "validator".parse::<NodeType>().unwrap(),
            NodeType::Validator
        );
        assert!("invalid".parse::<NodeType>().is_err());
    }

    #[test]
    fn test_node_type_display() {
        assert_eq!(format!("{}", NodeType::Light), "light");
        assert_eq!(format!("{}", NodeType::Full), "full");
        assert_eq!(format!("{}", NodeType::Validator), "validator");
    }

    #[test]
    fn test_default_config() {
        let config = NodeConfig::default();
        assert_eq!(config.port, 7000);
        assert!(!config.is_validator());
        assert!(config.is_full());
    }

    #[test]
    fn test_validator_config() {
        let config = NodeConfig::validator(9000);
        assert!(config.is_validator());
        assert_eq!(config.port, 9000);
    }
}
