/// Wallet CLI commands.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::path::PathBuf;

use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::crypto::seed::{DerivationPath, Wallet};

/// Dezon – Wallet CLI.
#[derive(Parser, Debug)]
#[command(name = "dezon-wallet", version, about = "Dezon wallet tool")]
pub struct WalletCli {
    #[command(subcommand)]
    pub command: WalletCommands,
}

/// Wallet subcommands.
#[derive(Subcommand, Debug)]
pub enum WalletCommands {
    /// Generate a new BLS keypair and save to file.
    Keygen {
        /// Output key file path.
        #[arg(long, default_value = "key.json")]
        output: PathBuf,
    },

    /// Display wallet info (address, public key) from key file.
    Info {
        /// Key file path.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,
    },

    /// Stake tokens (requires running node).
    Stake {
        /// Amount to stake (in base units, 10^18 per token).
        #[arg(long)]
        amount: u128,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Check balance.
    Balance {
        /// Address to check (defaults to key file address).
        #[arg(long)]
        address: Option<String>,

        /// Key file (used if --address not provided).
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Transfer tokens to another address.
    Transfer {
        /// Amount to transfer (in base units, 10^18 per token).
        #[arg(long)]
        amount: u128,

        /// Recipient address (hex, 20 bytes).
        #[arg(long)]
        to: String,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Sign a proposal file with the wallet key.
    Sign {
        /// Proposal JSON file to sign.
        #[arg(long)]
        proposal_file: PathBuf,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Output file (defaults to proposal file with .signed suffix).
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Submit a RAG task/query to a running node.
    SubmitRag {
        /// The query to submit.
        query: String,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Create a new Colony (sovereign sub-chain).
    ColonyCreate {
        /// Colony name.
        #[arg(long)]
        name: String,

        /// Escrow amount (base units).
        #[arg(long, default_value_t = 1_000_000_000_000_000_000u128)]
        escrow: u128,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Query Colony info.
    ColonyInfo {
        /// Colony ID (hex).
        colony_id: String,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Request to join an existing Colony.
    ColonyJoin {
        /// Colony ID (hex).
        #[arg(long)]
        colony_id: String,

        /// Node ID (public key or peer ID) of the joining node.
        #[arg(long)]
        node_id: String,

        /// Key file containing the node's BLS keypair.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Submit an IoT data transaction to a Colony.
    ColonySubmitTx {
        /// Colony ID (hex).
        #[arg(long)]
        colony_id: String,

        /// JSON data payload (sensor readings).
        #[arg(long)]
        data: String,

        /// Sender device/node ID.
        #[arg(long, default_value = "device-1")]
        sender: String,

        /// Encoding key ID (optional, for encrypted payloads).
        #[arg(long)]
        key_id: Option<String>,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Get a Colony's configuration (YAML).
    ColonyConfig {
        /// Colony ID (hex).
        colony_id: String,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Owner approves a pending node join request.
    ColonyApprove {
        /// Colony ID (hex).
        #[arg(long)]
        colony_id: String,

        /// Node ID to approve.
        #[arg(long)]
        node_id: String,

        /// Key file for the owner's signing key.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Owner updates a Colony's configuration from a YAML/JSON file.
    ColonyUpdateConfig {
        /// Colony ID (hex).
        #[arg(long)]
        colony_id: String,

        /// Path to the new config file (YAML or JSON).
        #[arg(long)]
        config_file: PathBuf,

        /// Key file for the owner's signing key.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Deposit (lock) tokens into a Colony via the bridge.
    BridgeDeposit {
        /// Colony ID (hex).
        #[arg(long)]
        colony_id: String,

        /// Amount to deposit (base units).
        #[arg(long)]
        amount: u128,

        /// Recipient address on the Colony (hex).
        #[arg(long)]
        recipient: String,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Withdraw (unlock) tokens from a Colony via the bridge.
    BridgeWithdraw {
        /// Colony ID (hex).
        #[arg(long)]
        colony_id: String,

        /// Amount to withdraw (base units).
        #[arg(long)]
        amount: u128,

        /// Recipient address on main chain (hex).
        #[arg(long)]
        recipient: String,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Multisig operations (treasury and shared accounts).
    Multisig {
        #[command(subcommand)]
        action: MultisigAction,
    },

    // ---- HD wallet commands (BIP-39 + SLIP-0010) ----
    /// Generate a new HD wallet with a 24-word BIP-39 mnemonic.
    ///
    /// Derives a BLS keypair at the default Dezon path (m/44'/1183'/0'/0/0)
    /// and saves it to a key file. The mnemonic is displayed once for backup.
    HdGenerate {
        /// BIP-39 passphrase ("25th word"). Leave empty for no passphrase.
        #[arg(long)]
        passphrase: Option<String>,

        /// Account index for derivation.
        #[arg(long, default_value = "0")]
        account: u32,

        /// Key index for derivation.
        #[arg(long, default_value = "0")]
        index: u32,

        /// Output key file path.
        #[arg(long, default_value = "key.json")]
        output: PathBuf,
    },

    /// Restore a wallet from a BIP-39 mnemonic phrase and derive a key.
    HdRestore {
        /// Space-separated mnemonic phrase (12 or 24 words).
        phrase: String,

        /// BIP-39 passphrase ("25th word").
        #[arg(long)]
        passphrase: Option<String>,

        /// Account index for derivation.
        #[arg(long, default_value = "0")]
        account: u32,

        /// Key index for derivation.
        #[arg(long, default_value = "0")]
        index: u32,

        /// Output key file path.
        #[arg(long, default_value = "key.json")]
        output: PathBuf,
    },

    /// Derive a key at a custom SLIP-0010 path from a mnemonic.
    HdDerive {
        /// Space-separated mnemonic phrase.
        phrase: String,

        /// Full derivation path (e.g. "m/44'/1183'/0'/0/0").
        path: String,

        /// BIP-39 passphrase ("25th word").
        #[arg(long)]
        passphrase: Option<String>,

        /// Output key file path.
        #[arg(long, default_value = "key.json")]
        output: PathBuf,
    },

    /// Generate all 7 treasury signer keys from a mnemonic.
    ///
    /// Derives keys at m/44'/1183'/0'/0/0 through m/44'/1183'/0'/0/6 and
    /// saves each to a separate file in the output directory.
    TreasuryGen {
        /// Space-separated mnemonic phrase.
        phrase: String,

        /// BIP-39 passphrase ("25th word").
        #[arg(long)]
        passphrase: Option<String>,

        /// Output directory for signer key files.
        #[arg(long, default_value = "treasury_keys/")]
        output_dir: PathBuf,
    },
}

/// Multisig subcommands.
#[derive(Subcommand, Debug)]
pub enum MultisigAction {
    /// Query multisig account info (signers, threshold, nonce, balance).
    Info {
        /// Multisig account address (hex).
        address: String,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },

    /// Build a multisig payload for signing (returns signing hash).
    Build {
        /// Multisig account address (hex).
        #[arg(long)]
        multisig_address: String,

        /// Recipient address (hex).
        #[arg(long)]
        to_address: String,

        /// Amount to transfer (base units, 10^18 per token).
        #[arg(long)]
        amount: u128,

        /// Node API address.
        #[arg(long)]
        node: String,
    },

    /// Sign a multisig payload with your key and output the partial signature.
    Sign {
        /// Signing hash (hex) from `multisig build`.
        #[arg(long)]
        signing_hash: String,

        /// Your signer index (0-based position in the signer array).
        #[arg(long)]
        signer_index: usize,

        /// Key file for signing.
        #[arg(long, default_value = "key.json")]
        key_file: PathBuf,
    },

    /// Execute a fully-signed multisig transfer.
    Execute {
        /// Multisig account address (hex).
        #[arg(long)]
        multisig_address: String,

        /// Recipient address (hex).
        #[arg(long)]
        to_address: String,

        /// Amount to transfer (base units, 10^18 per token).
        #[arg(long)]
        amount: u128,

        /// Collected signatures as JSON file (array of {signer_index, signature_hex}).
        #[arg(long)]
        signatures_file: PathBuf,

        /// Node API address.
        #[arg(long, default_value = "http://localhost:8000")]
        node: String,
    },
}

/// Key file format (JSON).
#[derive(Serialize)]
struct KeyFile {
    secret_key_hex: String,
    public_key_hex: String,
    address: String,
}

/// Execute a wallet command.
pub async fn execute_command(cli: WalletCli) -> Result<()> {
    match cli.command {
        WalletCommands::Keygen { output } => cmd_keygen(output),
        WalletCommands::Info { key_file } => cmd_info(key_file),
        WalletCommands::Stake {
            amount,
            key_file,
            node,
        } => cmd_stake(amount, key_file, node).await,
        WalletCommands::Balance {
            address,
            key_file,
            node,
        } => cmd_balance(address, key_file, node).await,
        WalletCommands::Transfer {
            amount,
            to,
            key_file,
            node,
        } => cmd_transfer(amount, to, key_file, node).await,
        WalletCommands::Sign {
            proposal_file,
            key_file,
            output,
        } => cmd_sign(proposal_file, key_file, output),
        WalletCommands::SubmitRag {
            query,
            key_file,
            node,
        } => cmd_submit_rag(query, key_file, node).await,
        WalletCommands::ColonyCreate {
            name,
            escrow,
            key_file,
            node,
        } => cmd_colony_create(name, escrow, key_file, node).await,
        WalletCommands::ColonyInfo { colony_id, node } => cmd_colony_info(colony_id, node).await,
        WalletCommands::ColonyJoin {
            colony_id,
            node_id,
            key_file,
            node,
        } => cmd_colony_join(colony_id, node_id, key_file, node).await,
        WalletCommands::ColonySubmitTx {
            colony_id,
            data,
            sender,
            key_id,
            node,
        } => cmd_colony_submit_tx(colony_id, data, sender, key_id, node).await,
        WalletCommands::ColonyConfig { colony_id, node } => {
            cmd_colony_config(colony_id, node).await
        }
        WalletCommands::ColonyApprove {
            colony_id,
            node_id,
            key_file,
            node,
        } => cmd_colony_approve(colony_id, node_id, key_file, node).await,
        WalletCommands::ColonyUpdateConfig {
            colony_id,
            config_file,
            key_file,
            node,
        } => cmd_colony_update_config(colony_id, config_file, key_file, node).await,
        WalletCommands::BridgeDeposit {
            colony_id,
            amount,
            recipient,
            key_file,
            node,
        } => cmd_bridge_deposit(colony_id, amount, recipient, key_file, node).await,
        WalletCommands::BridgeWithdraw {
            colony_id,
            amount,
            recipient,
            key_file,
            node,
        } => cmd_bridge_withdraw(colony_id, amount, recipient, key_file, node).await,
        WalletCommands::Multisig { action } => cmd_multisig(action).await,
        WalletCommands::HdGenerate {
            passphrase,
            account,
            index,
            output,
        } => cmd_hd_generate(passphrase, account, index, output),
        WalletCommands::HdRestore {
            phrase,
            passphrase,
            account,
            index,
            output,
        } => cmd_hd_restore(phrase, passphrase, account, index, output),
        WalletCommands::HdDerive {
            phrase,
            path,
            passphrase,
            output,
        } => cmd_hd_derive(phrase, path, passphrase, output),
        WalletCommands::TreasuryGen {
            phrase,
            passphrase,
            output_dir,
        } => cmd_treasury_gen(phrase, passphrase, output_dir),
    }
}

/// Build an HTTP client that bypasses system proxies for localhost connections.
///
/// macOS may have a system proxy configured (e.g. a VPN or filtering tool on
/// 127.0.0.1:PORT). `reqwest` picks this up via its `system-proxy` feature,
/// which causes requests to `http://localhost:8000` to be routed through the
/// proxy and return 503. By setting `no_proxy`, local connections go direct.
fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("Failed to build HTTP client")
}

/// Generate a new keypair.
fn cmd_keygen(output: PathBuf) -> Result<()> {
    let keypair = BlsKeyPair::generate()?;

    let key_file = KeyFile {
        secret_key_hex: hex::encode(keypair.secret_key_bytes()),
        public_key_hex: hex::encode(keypair.public_key_bytes()),
        address: keypair.address().to_hex(),
    };

    let json = serde_json::to_string_pretty(&key_file)?;
    std::fs::write(&output, &json)?;

    println!("New keypair generated and saved to: {}", output.display());
    println!("  Address:  {}", key_file.address);
    println!("  PubKey:   0x{}...", &key_file.public_key_hex[..16]);
    println!();
    println!("IMPORTANT: Keep your secret key safe! Do not share the key file.");

    Ok(())
}

/// Display wallet info.
fn cmd_info(key_file: PathBuf) -> Result<()> {
    let keypair = load_keypair(&key_file)?;
    let address = keypair.address();
    let pk_hex = hex::encode(keypair.public_key_bytes());
    let pk_prefix = &pk_hex[..16.min(pk_hex.len())];

    println!("Wallet Info:");
    println!("  Address:    {}", address);
    println!("  Public Key: 0x{}...", pk_prefix);
    println!("  Key File:   {}", key_file.display());
    Ok(())
}

/// Stake tokens.
async fn cmd_stake(amount: u128, key_file: PathBuf, node: String) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let body = serde_json::json!({
        "address": keypair.address().to_hex(),
        "amount": amount,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/stake", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;

    println!("Stake result ({}): {}", status, result);
    Ok(())
}

/// Check balance.
async fn cmd_balance(address: Option<String>, key_file: PathBuf, node: String) -> Result<()> {
    let addr = match address {
        Some(a) => a,
        None => {
            let keypair = load_keypair(&key_file)?;
            keypair.address().to_hex()
        }
    };

    let client = http_client();
    let response = client
        .get(format!("{}/api/balance/{}", node, addr))
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!(
            "Balance request failed ({}): {}",
            status,
            if body.is_empty() {
                "empty response — is the node running?".to_string()
            } else {
                body
            }
        );
    }

    let result: serde_json::Value = response.json().await?;
    println!(
        "Balance for {}: {}",
        addr,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Sign a proposal file.
fn cmd_sign(proposal_file: PathBuf, key_file: PathBuf, output: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let proposal_data = std::fs::read(&proposal_file).context("Failed to read proposal file")?;

    let signature = keypair.sign(&proposal_data)?;

    let output_path = output.unwrap_or_else(|| {
        let mut p = proposal_file.clone();
        p.set_extension("signed");
        p
    });

    let signed = serde_json::json!({
        "proposal_data_hex": hex::encode(&proposal_data),
        "signature_hex": hex::encode(&signature),
        "public_key_hex": hex::encode(keypair.public_key_bytes()),
        "address": keypair.address().to_hex(),
    });

    std::fs::write(&output_path, serde_json::to_string_pretty(&signed)?)?;
    let sig_hex = hex::encode(&signature);
    let sig_prefix = &sig_hex[..16.min(sig_hex.len())];
    println!("Signed proposal saved to: {}", output_path.display());
    println!("  Signature: 0x{}...", sig_prefix);
    Ok(())
}

/// Submit a RAG query.
async fn cmd_submit_rag(query: String, key_file: PathBuf, node: String) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let body = serde_json::json!({
        "query": query,
        "address": keypair.address().to_hex(),
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/proposals", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Proposal submission ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Create a new Colony.
async fn cmd_colony_create(
    name: String,
    escrow: u128,
    key_file: PathBuf,
    node: String,
) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let body = serde_json::json!({
        "name": name,
        "creator": keypair.address().to_hex(),
        "escrow": escrow,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/colony/create", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Colony creation ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Query Colony info.
async fn cmd_colony_info(colony_id: String, node: String) -> Result<()> {
    let client = http_client();
    let response = client
        .get(format!("{}/api/colony/{}", node, colony_id))
        .send()
        .await?;

    let result: serde_json::Value = response.json().await?;
    println!("Colony info: {}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

/// Request to join an existing Colony.
async fn cmd_colony_join(
    colony_id: String,
    node_id: String,
    key_file: PathBuf,
    node: String,
) -> Result<()> {
    let keypair = load_keypair(&key_file)?;
    let pubkey_hex = hex::encode(keypair.public_key_bytes());

    let body = serde_json::json!({
        "colony_id": colony_id,
        "node_id": node_id,
        "pubkey": pubkey_hex,
        "address": keypair.address().to_hex(),
        "timestamp": chrono::Utc::now().timestamp() as u64,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/colony/{}/join", node, colony_id))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Colony join request ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Submit an IoT data transaction to a Colony.
async fn cmd_colony_submit_tx(
    colony_id: String,
    data: String,
    sender: String,
    key_id: Option<String>,
    node: String,
) -> Result<()> {
    // Parse the data as JSON
    let data_json: serde_json::Value =
        serde_json::from_str(&data).map_err(|e| anyhow::anyhow!("Invalid JSON data: {}", e))?;

    let body = serde_json::json!({
        "sender": sender,
        "data": data_json,
        "key_id": key_id,
        "timestamp": chrono::Utc::now().timestamp() as u64,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/colony/{}/submit-tx", node, colony_id))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "IoT tx submitted ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Get a Colony's configuration.
async fn cmd_colony_config(colony_id: String, node: String) -> Result<()> {
    let client = http_client();
    let response = client
        .get(format!("{}/api/colony/{}/config", node, colony_id))
        .send()
        .await?;

    let result: serde_json::Value = response.json().await?;
    println!("Colony config: {}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

/// Owner approves a pending node join request.
async fn cmd_colony_approve(
    colony_id: String,
    node_id: String,
    key_file: PathBuf,
    node: String,
) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let body = serde_json::json!({
        "node_id": node_id,
        "owner": keypair.address().to_hex(),
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/colony/{}/approve", node, colony_id))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Colony approve ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Owner updates a Colony's configuration from a file.
async fn cmd_colony_update_config(
    colony_id: String,
    config_file: PathBuf,
    key_file: PathBuf,
    node: String,
) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    // Read the config file (YAML or JSON)
    let config_str = std::fs::read_to_string(&config_file)
        .map_err(|e| anyhow::anyhow!("Failed to read config file {:?}: {}", config_file, e))?;

    // Parse as JSON Value (works for both YAML and JSON inputs since serde_json
    // accepts JSON; for YAML, the server side can handle conversion)
    let config_json: serde_json::Value = if config_file
        .extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml")
    {
        serde_yaml::from_str(&config_str)
            .map_err(|e| anyhow::anyhow!("Invalid YAML config: {}", e))?
    } else {
        serde_json::from_str(&config_str)
            .map_err(|e| anyhow::anyhow!("Invalid JSON config: {}", e))?
    };

    let body = serde_json::json!({
        "owner": keypair.address().to_hex(),
        "config": config_json,
    });

    let client = http_client();
    let response = client
        .put(format!("{}/api/colony/{}/config", node, colony_id))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Colony config update ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Deposit (lock) tokens into a Colony via the bridge.
async fn cmd_bridge_deposit(
    colony_id: String,
    amount: u128,
    recipient: String,
    key_file: PathBuf,
    node: String,
) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let body = serde_json::json!({
        "colony_id": colony_id,
        "sender": keypair.address().to_hex(),
        "recipient": recipient,
        "amount": amount,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/bridge/deposit", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Bridge deposit ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Withdraw (unlock) tokens from a Colony via the bridge.
async fn cmd_bridge_withdraw(
    colony_id: String,
    amount: u128,
    recipient: String,
    key_file: PathBuf,
    node: String,
) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    let body = serde_json::json!({
        "colony_id": colony_id,
        "sender": keypair.address().to_hex(),
        "recipient": recipient,
        "amount": amount,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/bridge/withdraw", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Bridge withdraw ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Dispatch multisig subcommands.
async fn cmd_multisig(action: MultisigAction) -> Result<()> {
    match action {
        MultisigAction::Info { address, node } => cmd_multisig_info(address, node).await,
        MultisigAction::Build {
            multisig_address,
            to_address,
            amount,
            node,
        } => cmd_multisig_build(multisig_address, to_address, amount, node).await,
        MultisigAction::Sign {
            signing_hash,
            signer_index,
            key_file,
        } => cmd_multisig_sign(signing_hash, signer_index, key_file),
        MultisigAction::Execute {
            multisig_address,
            to_address,
            amount,
            signatures_file,
            node,
        } => {
            cmd_multisig_execute(multisig_address, to_address, amount, signatures_file, node).await
        }
    }
}

/// Query multisig account info.
async fn cmd_multisig_info(address: String, node: String) -> Result<()> {
    let client = http_client();
    let response = client
        .get(format!("{}/api/multisig/{}", node, address))
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Multisig account ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Build a multisig payload for signing.
async fn cmd_multisig_build(
    multisig_address: String,
    to_address: String,
    amount: u128,
    node: String,
) -> Result<()> {
    let body = serde_json::json!({
        "multisig_address": multisig_address,
        "to_address": to_address,
        "amount": amount,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/multisig/build", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Multisig build ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    println!();
    println!("Next steps:");
    println!("  1. Each signer runs: dezon-wallet multisig sign --signing-hash <HASH> --signer-index <IDX> --key-file <KEY>");
    println!("  2. Collect all partial signatures into a JSON file.");
    println!("  3. Run: dezon-wallet multisig execute --multisig-address <ADDR> --to-address <TO> --amount <AMT> --signatures-file sigs.json");
    Ok(())
}

/// Sign a multisig payload with the wallet key.
///
/// Outputs a JSON line with `signer_index` and `signature_hex` that can be
/// collected with other signers' outputs and passed to `multisig execute`.
fn cmd_multisig_sign(signing_hash: String, signer_index: usize, key_file: PathBuf) -> Result<()> {
    let keypair = load_keypair(&key_file)?;

    // Decode the signing hash (hex bytes to sign over)
    let message = hex::decode(&signing_hash).context("Invalid signing_hash hex")?;

    // Sign with the BLS key
    let signature = keypair.sign(&message)?;
    let sig_hex = hex::encode(&signature);

    let output = serde_json::json!({
        "signer_index": signer_index,
        "signature_hex": sig_hex,
    });

    println!("{}", serde_json::to_string_pretty(&output)?);
    println!();
    println!("Collect this output with other signers' outputs into a JSON array file,");
    println!("then pass it to 'dezon-wallet multisig execute --signatures-file <FILE>'.");
    Ok(())
}

/// Execute a fully-signed multisig transfer.
async fn cmd_multisig_execute(
    multisig_address: String,
    to_address: String,
    amount: u128,
    signatures_file: PathBuf,
    node: String,
) -> Result<()> {
    // Read the signatures file (JSON array of {signer_index, signature_hex})
    let sig_data = std::fs::read_to_string(&signatures_file).with_context(|| {
        format!(
            "Failed to read signatures file: {}",
            signatures_file.display()
        )
    })?;

    let sigs: Vec<serde_json::Value> = serde_json::from_str(&sig_data)
        .context("Signatures file must be a JSON array of {signer_index, signature_hex}")?;

    let signatures: Vec<serde_json::Value> = sigs
        .into_iter()
        .map(|s| {
            let idx = s["signer_index"].as_u64().unwrap() as usize;
            let sig_hex = s["signature_hex"].as_str().unwrap();
            serde_json::json!({
                "signer_index": idx,
                "signature": sig_hex,
            })
        })
        .collect();

    let body = serde_json::json!({
        "multisig_address": multisig_address,
        "to_address": to_address,
        "amount": amount,
        "signatures": signatures,
    });

    let client = http_client();
    let response = client
        .post(format!("{}/api/multisig/execute", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Multisig execute ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Load a keypair from a file (JSON format produced by `keygen`, or raw binary 80-byte fallback).
fn load_keypair(path: &PathBuf) -> Result<BlsKeyPair> {
    if !path.exists() {
        anyhow::bail!(
            "Key file not found: {}. Run 'dezon-wallet keygen' first.",
            path.display()
        );
    }
    let raw = std::fs::read(path)?;

    // Try JSON format first (the format written by `keygen`).
    if let Ok(text) = std::str::from_utf8(&raw) {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text) {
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
    BlsKeyPair::from_bytes(&raw)
        .context("Failed to parse key file. Make sure it was generated by 'dezon-wallet keygen'.")
}

/// Transfer tokens to another address.
///
/// Fetches the current nonce from the node, builds and signs a transfer
/// transaction locally, then submits it to the `/api/transfer` endpoint.
async fn cmd_transfer(amount: u128, to: String, key_file: PathBuf, node: String) -> Result<()> {
    use dezon_core::types::{Address, Transaction};

    let keypair = load_keypair(&key_file)?;
    let sender = keypair.address();

    // Parse recipient address
    let to_hex = to.trim_start_matches("0x");
    let to_bytes = hex::decode(to_hex).context("Invalid recipient hex")?;
    let recipient = Address::new({
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&to_bytes);
        arr
    });

    // Fetch current nonce from the node
    let nonce_url = format!("{}/api/nonce/{}", node, sender.to_hex());
    let client = http_client();
    let nonce_resp = client.get(&nonce_url).send().await?;
    if !nonce_resp.status().is_success() {
        anyhow::bail!(
            "Failed to fetch nonce ({}): {}",
            nonce_resp.status(),
            nonce_resp.text().await.unwrap_or_default()
        );
    }
    let nonce_data: serde_json::Value = nonce_resp.json().await?;
    let nonce: u64 = nonce_data["nonce"]
        .as_u64()
        .context("Missing 'nonce' field in response")?;

    // Build unsigned transfer transaction (gas_price = 1)
    let tx = Transaction::new_transfer(amount, recipient, sender, nonce, 1);

    // Sign the transaction
    let signing_hash = tx.signing_hash();
    let signature = keypair.sign(&signing_hash)?;

    // Send the fully-signed transfer request
    let body = serde_json::json!({
        "sender": sender.to_hex(),
        "public_key": hex::encode(keypair.public_key_bytes()),
        "to_address": to,
        "amount": amount,
        "nonce": nonce,
        "signature": hex::encode(&signature),
    });

    let response = client
        .post(format!("{}/api/transfer", node))
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let result = parse_json_response(status, response).await?;
    println!(
        "Transfer ({}): {}",
        status,
        serde_json::to_string_pretty(&result)?
    );
    Ok(())
}

/// Parse a JSON response body, checking the HTTP status first.
async fn parse_json_response(
    status: reqwest::StatusCode,
    response: reqwest::Response,
) -> Result<serde_json::Value> {
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!(
            "Request failed ({}): {}",
            status,
            if body.is_empty() {
                "empty response — is the node running on the specified address?".to_string()
            } else {
                body
            }
        );
    }
    response
        .json()
        .await
        .context("Failed to parse response as JSON")
}

// ---------------------------------------------------------------------------
// HD wallet commands (BIP-39 + SLIP-0010)
// ---------------------------------------------------------------------------

/// Generate a new HD wallet with 24-word mnemonic.
fn cmd_hd_generate(
    passphrase: Option<String>,
    account: u32,
    index: u32,
    output: PathBuf,
) -> Result<()> {
    let wallet = Wallet::generate()?;
    let phrase = wallet.mnemonic_phrase();
    let pw = passphrase.as_deref();

    let keypair = wallet.derive_default_keypair(account, index, pw)?;

    // Save key file
    let key_file = KeyFile {
        secret_key_hex: hex::encode(keypair.secret_key_bytes()),
        public_key_hex: hex::encode(keypair.public_key_bytes()),
        address: keypair.address().to_hex(),
    };
    let json = serde_json::to_string_pretty(&key_file)?;
    std::fs::write(&output, &json)?;

    // Display mnemonic for backup
    println!("═══════════════════════════════════════════════════════════════");
    println!("  NEW HD WALLET GENERATED");
    println!("═══════════════════════════════════════════════════════════════");
    println!();
    println!("  WRITE DOWN THE FOLLOWING MNEMONIC PHRASE:");
    println!();
    println!("  {}", phrase);
    println!();
    println!("  ⚠️  NEVER share, screenshot, or commit this mnemonic to git!");
    println!("  ⚠️  Store it in a secure location (e.g., steel backup, safe deposit box).");
    println!("  ⚠️  For mainnet, consider a hardware wallet.");
    println!();
    println!("  Derivation path: m/44'/1183'/{}/0/{}'", account, index);
    println!(
        "  Passphrase:       {}",
        pw.map_or("none".to_string(), |_| "***".to_string())
    );
    println!("  Address:          {}", key_file.address);
    println!("  Key file:         {}", output.display());
    println!();
    println!("═══════════════════════════════════════════════════════════════");

    Ok(())
}

/// Restore a wallet from a mnemonic phrase.
fn cmd_hd_restore(
    phrase: String,
    passphrase: Option<String>,
    account: u32,
    index: u32,
    output: PathBuf,
) -> Result<()> {
    let wallet = Wallet::from_mnemonic(&phrase)?;
    let pw = passphrase.as_deref();

    let keypair = wallet.derive_default_keypair(account, index, pw)?;

    let key_file = KeyFile {
        secret_key_hex: hex::encode(keypair.secret_key_bytes()),
        public_key_hex: hex::encode(keypair.public_key_bytes()),
        address: keypair.address().to_hex(),
    };
    let json = serde_json::to_string_pretty(&key_file)?;
    std::fs::write(&output, &json)?;

    println!("Wallet restored and key saved to: {}", output.display());
    println!("  Derivation path: m/44'/1183'/{}/0/{}'", account, index);
    println!("  Address:          {}", key_file.address);
    println!("  Word count:       {}", wallet.word_count());

    Ok(())
}

/// Derive a key at a custom path.
fn cmd_hd_derive(
    phrase: String,
    path_str: String,
    passphrase: Option<String>,
    output: PathBuf,
) -> Result<()> {
    let wallet = Wallet::from_mnemonic(&phrase)?;
    let path = DerivationPath::parse(&path_str)?;
    let pw = passphrase.as_deref();

    let keypair = wallet.derive_keypair(&path, pw)?;

    let key_file = KeyFile {
        secret_key_hex: hex::encode(keypair.secret_key_bytes()),
        public_key_hex: hex::encode(keypair.public_key_bytes()),
        address: keypair.address().to_hex(),
    };
    let json = serde_json::to_string_pretty(&key_file)?;
    std::fs::write(&output, &json)?;

    println!(
        "Key derived at path {} saved to: {}",
        path,
        output.display()
    );
    println!("  Address: {}", key_file.address);

    Ok(())
}

/// Generate all 7 treasury signer keys from a mnemonic.
fn cmd_treasury_gen(phrase: String, passphrase: Option<String>, output_dir: PathBuf) -> Result<()> {
    let wallet = Wallet::from_mnemonic(&phrase)?;
    let pw = passphrase.as_deref();

    // Create output directory if it doesn't exist
    std::fs::create_dir_all(&output_dir)?;

    println!("═══════════════════════════════════════════════════════════════");
    println!("  TREASURY SIGNER KEY GENERATION (7-of-5 multisig)");
    println!("═══════════════════════════════════════════════════════════════");
    println!();

    let mut addresses = Vec::new();
    for i in 0..7 {
        let keypair = wallet.derive_treasury_signer(i, pw)?;

        let key_file = KeyFile {
            secret_key_hex: hex::encode(keypair.secret_key_bytes()),
            public_key_hex: hex::encode(keypair.public_key_bytes()),
            address: keypair.address().to_hex(),
        };

        let filename = format!("treasury_signer_{}.json", i);
        let filepath = output_dir.join(&filename);
        let json = serde_json::to_string_pretty(&key_file)?;
        std::fs::write(&filepath, &json)?;

        addresses.push(key_file.address.clone());

        println!(
            "  Signer {}: m/44'/1183'/0'/0/{}' → {}",
            i, i, key_file.address
        );
    }

    println!();
    println!("  Output directory: {}", output_dir.display());
    println!("  Threshold: 5-of-7 (5 signatures required)");
    println!();
    println!("  ⚠️  DISTRIBUTE THESE KEYS TO SEPARATE SECURE LOCATIONS!");
    println!("  ⚠️  Each signer file contains a SECRET KEY — protect accordingly.");
    println!("  ⚠️  For mainnet, use hardware security modules (HSMs).");
    println!();
    println!("═══════════════════════════════════════════════════════════════");

    Ok(())
}
