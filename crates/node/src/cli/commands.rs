/// CLI commands for the Dezon node binary.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tokio::sync::mpsc;

use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::types::{NodeConfig, NodeType};

/// Dezon – RAGChain node CLI.
#[derive(Parser, Debug)]
#[command(name = "dezon-node", version, about = "RAGChain blockchain node")]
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

        /// Embedding API endpoint URL.
        #[arg(long, env = "DEZON_EMBED_URL")]
        embed_url: Option<String>,

        /// Generation API endpoint URL.
        #[arg(long, env = "DEZON_GEN_URL")]
        gen_url: Option<String>,

        /// Qdrant server URL.
        #[arg(long, env = "DEZON_QDRANT_URL")]
        qdrant_url: Option<String>,

        /// Qdrant collection name.
        #[arg(long, default_value = "dezon_kb")]
        qdrant_collection: String,

        /// Data directory for this node.
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,

        /// Knowledge base directory.
        #[arg(long, default_value = "./kb")]
        kb_dir: PathBuf,

        /// Key file path for this node.
        #[arg(long, default_value = "node_key.json")]
        key_file: PathBuf,

        /// Embedding dimensions.
        #[arg(long, default_value_t = 384)]
        embedding_dims: usize,

        /// Cosine similarity threshold for RAG validation.
        #[arg(long, default_value_t = 0.85)]
        similarity_threshold: f32,
    },

    /// Submit a RAG proposal to a running node.
    SubmitProposal {
        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,

        /// The query to submit.
        query: String,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,
    },

    /// Get node status.
    Status {
        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Index the knowledge base documents.
    IndexKb {
        /// Qdrant URL.
        #[arg(long, default_value = "http://localhost:6333")]
        qdrant_url: String,

        /// KB directory to index.
        #[arg(long, default_value = "./kb")]
        kb_dir: PathBuf,

        /// Embedding API endpoint.
        #[arg(long, default_value = "http://localhost:11434/api/embed")]
        embed_url: String,

        /// Embedding model name.
        #[arg(long, default_value = "nomic-embed-text")]
        model: String,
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
            embed_url,
            gen_url,
            qdrant_url,
            qdrant_collection,
            data_dir,
            kb_dir,
            key_file,
            embedding_dims,
            similarity_threshold,
        } => {
            start_node(
                node_type,
                port,
                api_port,
                peers,
                embed_url,
                gen_url,
                qdrant_url,
                qdrant_collection,
                data_dir,
                kb_dir,
                key_file,
                embedding_dims,
                similarity_threshold,
            )
            .await
        }

        Commands::SubmitProposal {
            node,
            query,
            key_file,
        } => submit_proposal(node, query, key_file).await,

        Commands::Status { node } => get_status(node).await,

        Commands::IndexKb {
            qdrant_url,
            kb_dir,
            embed_url,
            model,
        } => index_kb(qdrant_url, kb_dir, embed_url, model).await,
    }
}

/// Start the node based on the provided arguments.
#[allow(clippy::too_many_arguments)]
async fn start_node(
    node_type: String,
    port: u16,
    api_port: u16,
    peers: Vec<String>,
    embed_url: Option<String>,
    gen_url: Option<String>,
    qdrant_url: Option<String>,
    qdrant_collection: String,
    data_dir: PathBuf,
    kb_dir: PathBuf,
    key_file: PathBuf,
    embedding_dims: usize,
    similarity_threshold: f32,
) -> Result<()> {
    // Parse node type
    let ntype: NodeType = node_type
        .parse()
        .context("Invalid node type. Use: light, full, or validator")?;

    // Build config
    let mut config = NodeConfig {
        node_type: ntype.clone(),
        port,
        api_port,
        peers,
        data_dir,
        kb_dir,
        qdrant_collection,
        embedding_dims,
        similarity_threshold,
        ..Default::default()
    };

    if let Some(url) = embed_url {
        config.embedding_endpoint = url;
    }
    if let Some(url) = gen_url {
        config.generation_endpoint = url;
    }
    if let Some(url) = qdrant_url {
        config.qdrant_url = url;
    }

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

/// Submit a RAG proposal via HTTP API.
async fn submit_proposal(node_addr: String, query: String, _key_file: PathBuf) -> Result<()> {
    let body = serde_json::json!({
        "query": query,
    });

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/api/proposals", node_addr))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let body: serde_json::Value = response.json().await?;

    println!(
        "Response ({}): {}",
        status,
        serde_json::to_string_pretty(&body)?
    );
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

/// Index the knowledge base.
async fn index_kb(
    qdrant_url: String,
    kb_dir: PathBuf,
    embed_url: String,
    model: String,
) -> Result<()> {
    use dezon_core::rag::client::LlmClientConfig;
    use dezon_core::rag::embedder::Embedder;
    use dezon_core::rag::kb_indexer::KbIndexer;

    let config = LlmClientConfig {
        embedding_url: embed_url,
        embedding_model: model,
        ..Default::default()
    };

    let embedder = Embedder::new(config);

    // Check embedder connectivity before moving it into the indexer.
    println!("Checking embedding endpoint...");
    match embedder.health_check().await {
        Ok(true) => println!("Embedding endpoint is reachable."),
        Ok(false) => println!("WARNING: Embedding endpoint may not be reachable."),
        Err(e) => println!("WARNING: Embedding endpoint check failed: {}", e),
    }

    let indexer = KbIndexer::new(&qdrant_url, embedder, "dezon_kb".to_string())?;

    println!("Indexing KB from {:?}...", kb_dir);
    indexer.ensure_collection(384).await?;
    let count = indexer.index_directory(&kb_dir).await?;
    println!("Indexed {} chunks.", count);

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
