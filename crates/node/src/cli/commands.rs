/// CLI commands for the Dezon node binary.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tokio::sync::mpsc;

use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::types::{NodeConfig, NodeType};

/// Dezon – node CLI.
#[derive(Parser, Debug)]
#[command(name = "dezon-node", version, about = "Dezon blockchain node")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Available CLI subcommands.
#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the node.
    Start {
        /// Node type: light, full, or validator.
        #[arg(long, default_value = "full")]
        node_type: String,

        /// Port for P2P connections.
        #[arg(long, default_value_t = 7000)]
        port: u16,

        /// Port for the local HTTP API.
        #[arg(long, default_value_t = 8000)]
        api_port: u16,

        /// Bootstrap peer multiaddresses.
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Data directory for this node.
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,

        /// Key file path for this node.
        #[arg(long, default_value = "node_key.json")]
        key_file: PathBuf,
    },

    /// Get node status.
    Status {
        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Create a new chain from a treasury configuration of public keys.
    ///
    /// Each signer generates their own key on their own machine
    /// (`dezon-wallet treasury-gen` with that signer's mnemonic) and shares
    /// only the public key. The file lists those seven public keys. Secret
    /// keys never go into the file.
    Genesis {
        /// JSON file with the treasury address and seven signer public keys.
        #[arg(long)]
        treasury_config: PathBuf,

        /// Data directory that will hold the new chain.
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
}

/// Execute a CLI command.
pub async fn execute_command(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Start {
            node_type,
            port,
            api_port,
            peers,
            data_dir,
            key_file,
        } => start_node(node_type, port, api_port, peers, data_dir, key_file).await,

        Commands::Status { node } => get_status(node).await,

        Commands::Genesis {
            treasury_config,
            data_dir,
        } => create_genesis(treasury_config, data_dir),
    }
}

/// JSON treasury file: public keys only.
#[derive(serde::Deserialize)]
struct TreasuryFile {
    address: String,
    threshold: usize,
    signers: Vec<String>,
    #[serde(default)]
    nonce: u64,
}

/// Write a new chain whose treasury is the public keys in `treasury_config`.
fn create_genesis(treasury_config: PathBuf, data_dir: PathBuf) -> Result<()> {
    use dezon_core::chain::blockchain::Blockchain;
    use dezon_core::chain::genesis::validate_treasury_config;
    use dezon_core::types::{Address, MultisigConfig, PublicKeyBytes};

    let raw = std::fs::read_to_string(&treasury_config)
        .with_context(|| format!("Failed to read {}", treasury_config.display()))?;
    let file: TreasuryFile =
        serde_json::from_str(&raw).context("treasury config is not valid JSON")?;
    let mut signers = Vec::with_capacity(file.signers.len());
    for (i, hex_key) in file.signers.iter().enumerate() {
        let key = hex_key.strip_prefix("0x").unwrap_or(hex_key);
        let bytes = hex::decode(key).with_context(|| format!("signer {i} is not hex"))?;
        let arr: [u8; 48] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("signer {i} must be a 48-byte public key"))?;
        signers.push(PublicKeyBytes(arr));
    }
    let treasury = MultisigConfig {
        address: Address::from_hex(&file.address).context("treasury address")?,
        signers,
        threshold: file.threshold,
        nonce: file.nonce,
    };
    validate_treasury_config(&treasury)?;
    std::fs::create_dir_all(&data_dir)?;
    if Blockchain::open(&data_dir).is_ok() {
        anyhow::bail!(
            "a chain already exists at {}; refusing to replace its treasury",
            data_dir.display()
        );
    }
    let chain = Blockchain::open_with_treasury(&data_dir, &treasury)?;
    println!(
        "Genesis written to {} (height {})",
        data_dir.display(),
        chain.height()
    );
    println!("Treasury address: {}", treasury.address.to_hex());
    Ok(())
}

/// Start the node based on the provided arguments.
async fn start_node(
    node_type: String,
    port: u16,
    api_port: u16,
    peers: Vec<String>,
    data_dir: PathBuf,
    key_file: PathBuf,
) -> Result<()> {
    // Parse node type
    let ntype: NodeType = node_type
        .parse()
        .context("Invalid node type. Use: light, full, or validator")?;

    // Build config
    let config = NodeConfig {
        node_type: ntype.clone(),
        port,
        api_port,
        peers,
        data_dir,
        ..Default::default()
    };

    // Ensure the parent directory for the key file exists.
    if let Some(parent) = key_file.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Load or generate keypair
    let keypair = if key_file.exists() {
        load_keypair_json_or_raw(&key_file)?
    } else {
        let kp = BlsKeyPair::generate()?;
        let json = serde_json::json!({
            "secret_key_hex": hex::encode(kp.secret_key_bytes()),
            "public_key_hex": hex::encode(kp.public_key_bytes()),
            "address": kp.address().to_hex(),
        });
        std::fs::write(&key_file, serde_json::to_string_pretty(&json)?)?;
        println!("Generated new keypair, saved to: {}", key_file.display());
        println!("  Address: {}", kp.address());
        kp
    };

    // Create command channel
    let (_cmd_tx, cmd_rx) = mpsc::channel(32);

    // Start the node based on type
    match ntype {
        NodeType::Light => crate::node::light::run_light_node(config, keypair, cmd_rx).await?,
        NodeType::Full => crate::node::full::run_full_node(config, keypair, cmd_rx).await?,
        NodeType::Validator => {
            crate::node::validator::run_validator_node(config, keypair, cmd_rx).await?
        }
    }

    Ok(())
}

/// Get node status via HTTP API.
async fn get_status(node_addr: String) -> Result<()> {
    let client = reqwest::Client::new();
    let response = client
        .get(format!("{}/api/status", node_addr))
        .send()
        .await?;

    let body: serde_json::Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&body)?);
    Ok(())
}

/// Load a keypair from a JSON key file (wallet format) or raw binary 80-byte fallback.
fn load_keypair_json_or_raw(path: &PathBuf) -> Result<BlsKeyPair> {
    let raw = std::fs::read(path)?;
    // Try JSON format first (wallet's keygen output).
    if let Ok(data) = std::str::from_utf8(&raw) {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(data) {
            if let (Some(sk_hex), Some(pk_hex)) =
                (parsed.get("secret_key_hex"), parsed.get("public_key_hex"))
            {
                let sk = hex::decode(sk_hex.as_str().context("secret_key_hex is not a string")?)
                    .context("Invalid secret_key_hex")?;
                let pk = hex::decode(pk_hex.as_str().context("public_key_hex is not a string")?)
                    .context("Invalid public_key_hex")?;
                let mut bytes = sk;
                bytes.extend_from_slice(&pk);
                return BlsKeyPair::from_bytes(&bytes)
                    .context("Failed to reconstruct keypair from JSON key file.");
            }
        }
    }
    // Fallback: raw binary 80-byte format (sk || pk).
    BlsKeyPair::from_bytes(&raw).context("Failed to parse key file.")
}
