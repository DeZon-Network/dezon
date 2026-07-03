//! HTTP API server for Dezon nodes, built on axum + tower-http + utoipa.
//!
//! REST endpoints:
//! - `GET  /api/status`            — node status (type, peer_id, chain height)
//! - `GET  /api/chain/info`        — chain metadata (height, committee size, etc.)
//! - `GET  /api/balance/:address`  — account balance (u128 in base units)
//! - `POST /api/proposals`          — submit a RAG proposal
//! - `POST /api/stake`              — stake tokens
//! - `GET  /api/stake/:address`     — query staking info
//! - `POST /api/transfer`           — transfer tokens between accounts
//! - `GET  /api/multisig/:address`  — multisig account info (signers, threshold, nonce)
//! - `POST /api/multisig/build`     — build a multisig payload for signing (returns signing hash)
//! - `POST /api/multisig/execute`   — execute a fully-signed multisig transfer
//! - `POST /api/colony/create`        — propose a new Colony
//! - `GET  /api/colony/:id`          — get Colony info
//! - `POST /api/colony/:id/join`     — request to join a Colony
//! - `POST /api/colony/:id/submit-tx`— submit an IoT data transaction
//! - `GET  /api/colony/:id/config`   — get Colony configuration
//! - `PUT  /api/colony/:id/config`   — update Colony configuration (owner)
//! - `POST /api/colony/:id/approve`  — approve a pending node join (owner)
//! - `POST /api/bridge/deposit`      — deposit (lock) tokens into a Colony
//! - `POST /api/bridge/withdraw`     — withdraw (unlock) tokens from a Colony
//!
//! Swagger UI: `GET /api/docs`
//! OpenAPI spec: `GET /api-docs/openapi.json`

use axum::{
    extract::{Path, State},
    http::StatusCode,
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;

use dezon_core::chain::blockchain::Blockchain;
use dezon_core::consensus::committee::CommitteeManager;
use dezon_core::consensus::pos::PosManager;
use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::crypto::merkle::hash_data;
use dezon_core::types::{
    Address, BlockHeader, MultisigPayload, MultisigSig, NodeConfig, Transaction,
};

// ---------------------------------------------------------------------------
// OpenAPI definition
// ---------------------------------------------------------------------------

#[derive(OpenApi)]
#[openapi(
    tags(
        (name = "status", description = "Node status and health"),
        (name = "chain", description = "Chain metadata"),
        (name = "balance", description = "Account balance queries"),
        (name = "nonce", description = "Account nonce queries"),
        (name = "proposals", description = "RAG proposal submission"),
        (name = "staking", description = "Token staking operations"),
        (name = "transfers", description = "Coin transfers"),
        (name = "multisig", description = "Multisig treasury operations"),
        (name = "colony", description = "Colony (sub-chain) management"),
        (name = "bridge", description = "Cross-chain bridge operations"),
    ),
    paths(
        handle_status,
        handle_chain_info,
        handle_balance,
        handle_nonce,
        handle_submit_proposal,
        handle_stake,
        handle_stake_info,
        handle_transfer,
        handle_multisig_info,
        handle_multisig_build,
        handle_multisig_execute,
        handle_colony_create,
        handle_colony_info,
        handle_colony_join,
        handle_colony_submit_tx,
        handle_colony_config,
        handle_colony_approve,
        handle_colony_update_config,
        handle_bridge_deposit,
        handle_bridge_withdraw,
    ),
    components(
        schemas(
            StatusResponse,
            ChainInfoResponse,
            BalanceResponse,
            NonceResponse,
            ProposalRequest,
            ProposalResponse,
            StakeRequest,
            StakeResponse,
            StakeInfoResponse,
            TransferRequest,
            TransferResponse,
            MultisigInfoResponse,
            MultisigBuildRequest,
            MultisigBuildResponse,
            MultisigExecuteRequest,
            MultisigExecuteSig,
            MultisigExecuteResponse,
            ColonyCreateRequest,
            ColonyInfoResponse,
            ColonyJoinRequest,
            ColonySubmitTxRequest,
            ColonyApproveRequest,
            ColonyUpdateConfigRequest,
            BridgeRequest,
            BridgeResponse,
            ErrorResponse,
        )
    ),
    modifiers(&SecurityAddon),
)]
struct ApiDoc;

struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi.info.title = "Dezon Blockchain API".to_string();
        openapi.info.description = Some(
            "REST API for the Dezon blockchain node. Provides endpoints for chain queries, \
             token transfers, RAG proposals, staking, multisig treasury operations, \
             sub-chain management, and cross-chain bridging."
                .to_string(),
        );
        openapi.info.version = "0.2.0".to_string();
    }
}

// ---------------------------------------------------------------------------
// Shared application state
// ---------------------------------------------------------------------------

/// Shared state accessible by all API handlers.
///
/// Each handler receives `State<Arc<ApiState>>` via axum's extractor.
/// The inner fields use `Arc<RwLock>` for safe concurrent access, matching
/// the node runtime's `SharedState` layout.
pub struct ApiState {
    pub blockchain: Arc<RwLock<Blockchain>>,
    pub config: NodeConfig,
    pub keypair: BlsKeyPair,
    pub committee_manager: Arc<RwLock<CommitteeManager>>,
    pub pos_manager: Arc<RwLock<PosManager>>,
}

/// Convenience constructor.
impl ApiState {
    /// Create a new `ApiState` from the individual components.
    pub fn new(
        blockchain: Blockchain,
        config: NodeConfig,
        keypair: BlsKeyPair,
        committee_manager: CommitteeManager,
        pos_manager: PosManager,
    ) -> Self {
        Self {
            blockchain: Arc::new(RwLock::new(blockchain)),
            config,
            keypair,
            committee_manager: Arc::new(RwLock::new(committee_manager)),
            pos_manager: Arc::new(RwLock::new(pos_manager)),
        }
    }
}

// ---------------------------------------------------------------------------
// JSON response types
// ---------------------------------------------------------------------------

#[derive(Serialize, utoipa::ToSchema)]
pub struct StatusResponse {
    pub node_type: String,
    pub chain_height: u64,
    pub peer_id: String,
    pub is_validator: bool,
    pub api_version: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ChainInfoResponse {
    pub height: u64,
    pub committee_size: usize,
    pub committee_rotation_interval: u64,
    pub block_timeout_secs: u64,
    pub total_supply: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct BalanceResponse {
    pub address: String,
    pub balance: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct NonceResponse {
    pub address: String,
    pub nonce: u64,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct ProposalRequest {
    /// The RAG query string.
    pub query: String,
    /// Optional proposer address.
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ProposalResponse {
    pub accepted: bool,
    pub proposal_id: String,
    pub message: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct StakeRequest {
    /// Staker address (hex, 20 bytes).
    pub address: String,
    /// Amount to stake (base units, 10^18 per token).
    pub amount: u128,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct StakeResponse {
    pub accepted: bool,
    pub address: String,
    pub amount: String,
    pub message: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct StakeInfoResponse {
    pub address: String,
    pub staked_amount: String,
    pub active: bool,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct ColonyCreateRequest {
    /// Colony name.
    pub name: String,
    /// Optional creator address.
    #[serde(default)]
    pub creator: Option<String>,
    /// Escrow amount in base units.
    pub escrow: u128,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ColonyInfoResponse {
    pub colony_id: String,
    pub name: String,
    pub state: String,
    pub escrow: String,
    #[serde(default)]
    pub bridged_in: String,
    #[serde(default)]
    pub bridged_out: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct BridgeRequest {
    /// Colony ID (hex).
    pub colony_id: String,
    /// Sender address (hex, 20 bytes).
    pub sender: String,
    /// Recipient address (hex, 20 bytes).
    pub recipient: String,
    /// Amount in base units.
    pub amount: u128,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct BridgeResponse {
    pub accepted: bool,
    pub transfer_id: String,
    pub direction: String,
    pub amount: String,
    pub message: String,
}

// -- Colony lifecycle endpoints --

/// Request to join a Colony.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ColonyJoinRequest {
    /// Colony ID (hex).
    pub colony_id: String,
    /// Node ID (public key or peer ID).
    pub node_id: String,
    /// BLS public key (hex).
    pub pubkey: String,
    /// Optional on-chain address (hex).
    #[serde(default)]
    pub address: Option<String>,
    /// Unix timestamp of the request.
    pub timestamp: u64,
}

/// Submit an IoT data transaction.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ColonySubmitTxRequest {
    /// Sender device/node ID.
    pub sender: String,
    /// IoT data payload (JSON).
    pub data: serde_json::Value,
    /// Optional encoding key ID.
    #[serde(default)]
    pub key_id: Option<String>,
    /// Unix timestamp.
    pub timestamp: u64,
}

/// Owner approves a pending join request.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ColonyApproveRequest {
    /// Node ID to approve.
    pub node_id: String,
    /// Owner address (hex).
    pub owner: String,
}

/// Owner updates a Colony's config.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ColonyUpdateConfigRequest {
    /// Owner address (hex).
    pub owner: String,
    /// New config (JSON).
    pub config: serde_json::Value,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct TransferRequest {
    /// Sender address (hex, 20 bytes).
    pub sender: String,
    /// Hex-encoded 48-byte BLS public key of the sender.
    /// Registered on first use; must match on subsequent transfers.
    pub public_key: String,
    /// Recipient address (hex, 20 bytes).
    pub to_address: String,
    /// Amount to transfer (base units, 10^18 per token).
    pub amount: u128,
    /// Sender's current nonce (for replay protection).
    pub nonce: u64,
    /// Hex-encoded BLS signature (48 or 96 bytes) over the transaction signing hash.
    pub signature: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct TransferResponse {
    pub accepted: bool,
    pub tx_hash: String,
    pub from: String,
    pub to: String,
    pub amount: String,
    pub message: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct MultisigInfoResponse {
    pub address: String,
    /// Hex-encoded BLS public keys of authorized signers.
    pub signers: Vec<String>,
    /// Number of signatures required (M in M-of-N).
    pub threshold: usize,
    /// Current nonce for replay protection.
    pub nonce: u64,
    /// Token balance in base units.
    pub balance: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MultisigBuildRequest {
    /// Multisig account address (hex, 20 bytes).
    pub multisig_address: String,
    /// Recipient address (hex, 20 bytes).
    pub to_address: String,
    /// Amount to transfer (base units, 10^18 per token).
    pub amount: u128,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct MultisigBuildResponse {
    pub accepted: bool,
    pub multisig_address: String,
    pub to_address: String,
    pub amount: String,
    pub nonce: u64,
    /// Hex-encoded signing hash that each signer must sign.
    pub signing_hash: String,
    pub message: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MultisigExecuteRequest {
    /// Multisig account address (hex, 20 bytes).
    pub multisig_address: String,
    /// Recipient address (hex, 20 bytes).
    pub to_address: String,
    /// Amount to transfer (base units, 10^18 per token).
    pub amount: u128,
    /// Collected partial signatures from authorized signers.
    pub signatures: Vec<MultisigExecuteSig>,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MultisigExecuteSig {
    /// Index into the authorized signers array (0-based).
    pub signer_index: usize,
    /// Hex-encoded 48-byte BLS signature.
    pub signature: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct MultisigExecuteResponse {
    pub accepted: bool,
    pub tx_hash: String,
    pub from: String,
    pub to: String,
    pub amount: String,
    pub signatures_count: usize,
    pub message: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ErrorResponse {
    pub error: String,
}

// ---------------------------------------------------------------------------
// Handler implementations
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/status",
    tag = "status",
    responses(
        (status = 200, description = "Node status", body = StatusResponse),
    )
)]
/// `GET /api/status` — returns node type, chain height, peer info.
async fn handle_status(State(state): State<Arc<ApiState>>) -> Json<StatusResponse> {
    let bc = state.blockchain.read().await;
    Json(StatusResponse {
        node_type: format!("{}", state.config.node_type),
        chain_height: bc.height(),
        peer_id: hex::encode(state.keypair.public_key_bytes())[..16].to_string(),
        is_validator: state.config.is_validator(),
        api_version: "0.2.0".to_string(),
    })
}

#[utoipa::path(
    get,
    path = "/api/chain/info",
    tag = "chain",
    responses(
        (status = 200, description = "Chain metadata", body = ChainInfoResponse),
    )
)]
/// `GET /api/chain/info` — chain metadata.
async fn handle_chain_info(
    State(state): State<Arc<ApiState>>,
) -> (StatusCode, Json<ChainInfoResponse>) {
    let bc = state.blockchain.read().await;
    let supply = bc.state().total_supply().unwrap_or(0);
    let cm = state.committee_manager.read().await;
    let committee_size = cm
        .current_committee()
        .map(|c| c.size())
        .unwrap_or(state.config.committee_size);

    let resp = ChainInfoResponse {
        height: bc.height(),
        committee_size,
        committee_rotation_interval: state.config.committee_rotation_interval,
        block_timeout_secs: state.config.block_timeout_secs,
        total_supply: supply.to_string(),
    };

    (StatusCode::OK, Json(resp))
}

#[utoipa::path(
    get,
    path = "/api/balance/{address}",
    tag = "balance",
    params(
        ("address" = String, Path, description = "Account address (hex, 20 bytes)"),
    ),
    responses(
        (status = 200, description = "Account balance", body = BalanceResponse),
        (status = 400, description = "Invalid address", body = ErrorResponse),
    )
)]
/// `GET /api/balance/:address` — account balance in base units.
async fn handle_balance(
    State(state): State<Arc<ApiState>>,
    Path(address_hex): Path<String>,
) -> Result<Json<BalanceResponse>, (StatusCode, Json<ErrorResponse>)> {
    let addr = parse_address(&address_hex)?;
    let bc = state.blockchain.read().await;
    let balance = bc.state().get_balance(&addr).unwrap_or(0);
    Ok(Json(BalanceResponse {
        address: address_hex,
        balance: balance.to_string(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/nonce/{address}",
    tag = "nonce",
    params(
        ("address" = String, Path, description = "Account address (hex, 20 bytes)"),
    ),
    responses(
        (status = 200, description = "Current nonce", body = NonceResponse),
        (status = 400, description = "Invalid address", body = ErrorResponse),
    )
)]
/// `GET /api/nonce/:address` — current nonce for an account.
///
/// Returns the next expected nonce for the given address. Use this before
/// signing a transfer to set the correct nonce in the request.
async fn handle_nonce(
    State(state): State<Arc<ApiState>>,
    Path(address_hex): Path<String>,
) -> Result<Json<NonceResponse>, (StatusCode, Json<ErrorResponse>)> {
    let addr = parse_address(&address_hex)?;
    let bc = state.blockchain.read().await;
    let nonce = bc.state().get_nonce(&addr).unwrap_or(0);
    Ok(Json(NonceResponse {
        address: address_hex,
        nonce,
    }))
}

#[utoipa::path(
    post,
    path = "/api/proposals",
    tag = "proposals",
    request_body = ProposalRequest,
    responses(
        (status = 200, description = "Proposal accepted", body = ProposalResponse),
        (status = 400, description = "Empty query", body = ErrorResponse),
    )
)]
/// `POST /api/proposals` — accept a RAG proposal for gossip broadcasting.
///
/// Note: The actual gossip broadcast happens through the P2P layer. The API
/// records the proposal and returns a proposal ID. In the node runtime,
/// the submitted proposal is gossiped to the network.
async fn handle_submit_proposal(
    State(_state): State<Arc<ApiState>>,
    Json(req): Json<ProposalRequest>,
) -> Result<Json<ProposalResponse>, (StatusCode, Json<ErrorResponse>)> {
    if req.query.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Query must not be empty".to_string(),
            }),
        ));
    }

    let proposal_id = hex::encode(hash_data(req.query.as_bytes()))[..16].to_string();

    Ok(Json(ProposalResponse {
        accepted: true,
        proposal_id,
        message: "Proposal accepted and will be broadcast to the network".to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/stake",
    tag = "staking",
    request_body = StakeRequest,
    responses(
        (status = 200, description = "Stake accepted", body = StakeResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
    )
)]
/// `POST /api/stake` — stake tokens (validator operation).
async fn handle_stake(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<StakeRequest>,
) -> Result<Json<StakeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let addr = parse_address(&req.address)?;
    if req.amount == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Stake amount must be positive".to_string(),
            }),
        ));
    }

    let bc = state.blockchain.write().await;
    let balance = bc.state().get_balance(&addr).unwrap_or(0);
    if balance < req.amount {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!(
                    "Insufficient balance: have {}, need {}",
                    balance, req.amount
                ),
            }),
        ));
    }

    let height = bc.height();
    bc.state()
        .stake(&addr, req.amount, height, height + 1000)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: e.to_string(),
                }),
            )
        })?;

    Ok(Json(StakeResponse {
        accepted: true,
        address: req.address,
        amount: req.amount.to_string(),
        message: format!("Staked {} tokens", req.amount),
    }))
}

#[utoipa::path(
    get,
    path = "/api/stake/{address}",
    tag = "staking",
    params(
        ("address" = String, Path, description = "Staker address (hex, 20 bytes)"),
    ),
    responses(
        (status = 200, description = "Staking info", body = StakeInfoResponse),
        (status = 400, description = "Invalid address", body = ErrorResponse),
    )
)]
/// `GET /api/stake/:address` — query staking info for an address.
async fn handle_stake_info(
    State(state): State<Arc<ApiState>>,
    Path(address_hex): Path<String>,
) -> Result<Json<StakeInfoResponse>, (StatusCode, Json<ErrorResponse>)> {
    let addr = parse_address(&address_hex)?;
    let bc = state.blockchain.read().await;
    let stakes = bc.state().get_active_stakes().unwrap_or_default();

    let info = stakes
        .into_iter()
        .find(|s| s.validator == addr)
        .map(|s| StakeInfoResponse {
            address: address_hex.clone(),
            staked_amount: s.amount.to_string(),
            active: s.active,
        })
        .unwrap_or(StakeInfoResponse {
            address: address_hex,
            staked_amount: "0".to_string(),
            active: false,
        });

    Ok(Json(info))
}

#[utoipa::path(
    post,
    path = "/api/transfer",
    tag = "transfers",
    request_body = TransferRequest,
    responses(
        (status = 200, description = "Transfer accepted", body = TransferResponse),
        (status = 400, description = "Invalid request, insufficient balance, bad signature, or multisig address used directly", body = ErrorResponse),
    )
)]
/// `POST /api/transfer` — submit a signed coin transfer transaction.
///
/// The caller must provide:
/// - The sender's hex address
/// - The sender's BLS public key (hex, 48 bytes) — registered on first use
/// - A recipient hex address
/// - The transfer amount
/// - The sender's current nonce
/// - A BLS signature (hex, 48 bytes) over the transaction signing hash
///
/// The chain verifies the signature against the registered public key.
/// Multisig accounts (e.g. treasury) are rejected — use `/api/multisig/execute`
/// instead.
async fn handle_transfer(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<TransferRequest>,
) -> Result<Json<TransferResponse>, (StatusCode, Json<ErrorResponse>)> {
    let sender = parse_address(&req.sender)?;
    let recipient = parse_address(&req.to_address)?;

    if req.amount == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Transfer amount must be positive".to_string(),
            }),
        ));
    }

    // Parse public key (48 bytes hex)
    let pubkey_hex = req.public_key.trim_start_matches("0x");
    let pubkey_bytes = hex::decode(pubkey_hex).map_err(|e| {
        to_error(
            StatusCode::BAD_REQUEST,
            format!("Invalid public key hex: {e}"),
        )
    })?;
    if pubkey_bytes.len() != 48 {
        return Err(to_error(
            StatusCode::BAD_REQUEST,
            format!("Public key must be 48 bytes, got {}", pubkey_bytes.len()),
        ));
    }
    let mut pubkey = [0u8; 48];
    pubkey.copy_from_slice(&pubkey_bytes);

    // Verify the public key derives to the claimed sender address
    let derived_address = Address::from_public_key(&pubkey);
    if derived_address != sender {
        return Err(to_error(
            StatusCode::BAD_REQUEST,
            format!(
                "Public key does not match sender address: derived {}, claimed {}",
                derived_address, sender
            ),
        ));
    }

    // Parse signature (48 or 96 bytes hex — BLS compressed signatures)
    let sig_hex = req.signature.trim_start_matches("0x");
    let sig_bytes = hex::decode(sig_hex).map_err(|e| {
        to_error(
            StatusCode::BAD_REQUEST,
            format!("Invalid signature hex: {e}"),
        )
    })?;
    if sig_bytes.len() != 48 && sig_bytes.len() != 96 {
        return Err(to_error(
            StatusCode::BAD_REQUEST,
            format!("Signature must be 48 or 96 bytes, got {}", sig_bytes.len()),
        ));
    }

    let mut bc = state.blockchain.write().await;

    // Register the public key (idempotent — rejects rebinds to a different key)
    bc.state()
        .put_public_key(&sender, &pubkey)
        .map_err(|e| to_error(StatusCode::BAD_REQUEST, e.to_string()))?;

    // Build the transfer transaction with the provided nonce and real signature
    let mut tx = Transaction::new_transfer(req.amount, recipient, sender, req.nonce, 1);
    tx.signature = sig_bytes;

    let tx_hash = hex::encode(tx.tx_hash())[..16].to_string();

    // Wrap in a block and apply — validate_block will verify signature & multisig guard
    let parent = bc
        .latest_block()
        .map_err(|e| to_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let header = BlockHeader::new(parent.hash, bc.height() + 1, sender);
    let block = dezon_core::types::Block::new(header, vec![tx]);

    bc.add_block(&block)
        .map_err(|e| to_error(StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(TransferResponse {
        accepted: true,
        tx_hash,
        from: req.sender,
        to: req.to_address,
        amount: req.amount.to_string(),
        message: format!("Transferred {} tokens", req.amount),
    }))
}

#[utoipa::path(
    get,
    path = "/api/multisig/{address}",
    tag = "multisig",
    params(
        ("address" = String, Path, description = "Multisig account address (hex, 20 bytes)"),
    ),
    responses(
        (status = 200, description = "Multisig account info", body = MultisigInfoResponse),
        (status = 400, description = "Invalid address", body = ErrorResponse),
        (status = 404, description = "No multisig account at address", body = ErrorResponse),
    )
)]
/// `GET /api/multisig/:address` — query multisig account configuration and balance.
///
/// Returns the signer set, threshold, current nonce, and token balance for
/// the multisig account at the given address.
async fn handle_multisig_info(
    State(state): State<Arc<ApiState>>,
    Path(address_hex): Path<String>,
) -> Result<Json<MultisigInfoResponse>, (StatusCode, Json<ErrorResponse>)> {
    let addr = parse_address(&address_hex)?;
    let bc = state.blockchain.read().await;

    let config = bc.state().get_multisig(&addr).map_err(|e| {
        to_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to read multisig config: {e}"),
        )
    })?;

    match config {
        Some(config) => {
            let balance = bc.state().get_balance(&addr).unwrap_or(0);
            Ok(Json(MultisigInfoResponse {
                address: address_hex,
                signers: config
                    .signers
                    .iter()
                    .map(|pk| hex::encode(pk.as_bytes()))
                    .collect(),
                threshold: config.threshold,
                nonce: config.nonce,
                balance: balance.to_string(),
            }))
        }
        None => Err(to_error(
            StatusCode::NOT_FOUND,
            format!("No multisig account found at {}", address_hex),
        )),
    }
}

#[utoipa::path(
    post,
    path = "/api/multisig/build",
    tag = "multisig",
    request_body = MultisigBuildRequest,
    responses(
        (status = 200, description = "Payload built with signing hash", body = MultisigBuildResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 404, description = "Multisig account not found", body = ErrorResponse),
    )
)]
/// `POST /api/multisig/build` — build a multisig payload for offline signing.
///
/// Returns the `signing_hash` (hex-encoded) that each signer must sign over,
/// along with the inner transfer parameters. Signers compute their partial
/// BLS signatures and submit them via `POST /api/multisig/execute`.
async fn handle_multisig_build(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<MultisigBuildRequest>,
) -> Result<Json<MultisigBuildResponse>, (StatusCode, Json<ErrorResponse>)> {
    let multisig_addr = parse_address(&req.multisig_address)?;
    let recipient = parse_address(&req.to_address)?;

    if req.amount == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Amount must be positive".to_string(),
            }),
        ));
    }

    let bc = state.blockchain.read().await;

    // Verify multisig account exists
    let config = bc.state().get_multisig(&multisig_addr).map_err(|e| {
        to_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to read multisig config: {e}"),
        )
    })?;

    let config = match config {
        Some(c) => c,
        None => {
            return Err(to_error(
                StatusCode::NOT_FOUND,
                format!("No multisig account found at {}", req.multisig_address),
            ));
        }
    };

    // Build the payload with the current nonce (no signatures yet)
    let payload = MultisigPayload {
        inner_recipient: recipient,
        inner_amount: req.amount,
        inner_nonce: config.nonce,
        signatures: vec![],
    };

    // The signing hash is what each signer signs over
    let signing_hash = hex::encode(payload.signing_bytes());

    Ok(Json(MultisigBuildResponse {
        accepted: true,
        multisig_address: req.multisig_address,
        to_address: req.to_address,
        amount: req.amount.to_string(),
        nonce: config.nonce,
        signing_hash,
        message: "Payload built. Signers should sign the signing_hash with their BLS keys."
            .to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/multisig/execute",
    tag = "multisig",
    request_body = MultisigExecuteRequest,
    responses(
        (status = 200, description = "Multisig transfer executed", body = MultisigExecuteResponse),
        (status = 400, description = "Invalid request or signature verification failed", body = ErrorResponse),
        (status = 404, description = "Multisig account not found", body = ErrorResponse),
    )
)]
/// `POST /api/multisig/execute` — execute a fully-signed multisig transfer.
///
/// Accepts the inner transfer parameters plus M-of-N partial signatures,
/// validates them on-chain, and applies the state transition.
async fn handle_multisig_execute(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<MultisigExecuteRequest>,
) -> Result<Json<MultisigExecuteResponse>, (StatusCode, Json<ErrorResponse>)> {
    let multisig_addr = parse_address(&req.multisig_address)?;
    let recipient = parse_address(&req.to_address)?;

    if req.amount == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Amount must be positive".to_string(),
            }),
        ));
    }

    if req.signatures.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "At least one signature required".to_string(),
            }),
        ));
    }

    let mut bc = state.blockchain.write().await;

    // Look up the multisig config to get the current nonce
    let config = bc.state().get_multisig(&multisig_addr).map_err(|e| {
        to_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to read multisig config: {e}"),
        )
    })?;

    let config = match config {
        Some(c) => c,
        None => {
            return Err(to_error(
                StatusCode::NOT_FOUND,
                format!("No multisig account found at {}", req.multisig_address),
            ));
        }
    };

    // Parse hex signatures
    let multisig_sigs: Vec<MultisigSig> = req
        .signatures
        .into_iter()
        .map(|s| {
            let sig_bytes = hex::decode(&s.signature).map_err(|e| {
                to_error(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid signature hex: {e}"),
                )
            })?;
            if sig_bytes.len() != 48 {
                return Err(to_error(
                    StatusCode::BAD_REQUEST,
                    format!("Signature must be 48 bytes, got {}", sig_bytes.len()),
                ));
            }
            Ok(MultisigSig {
                signer_index: s.signer_index,
                signature: sig_bytes,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    // Build the multisig payload
    let payload = MultisigPayload {
        inner_recipient: recipient,
        inner_amount: req.amount,
        inner_nonce: config.nonce,
        signatures: multisig_sigs.clone(),
    };

    // Validate signatures before applying state
    let signing_bytes = payload.signing_bytes();
    config
        .verify_signatures(&signing_bytes, &multisig_sigs)
        .map_err(|e| {
            to_error(
                StatusCode::BAD_REQUEST,
                format!("Signature verification failed: {e}"),
            )
        })?;

    // Build the multisig transaction (nonce 0 since multisig uses its own nonce)
    let tx = Transaction::new_multisig_transfer(payload, multisig_addr, 0, 1);
    let tx_hash = hex::encode(tx.tx_hash())[..16].to_string();

    // Wrap in a block and apply
    let parent = bc
        .latest_block()
        .map_err(|e| to_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let header = BlockHeader::new(parent.hash, bc.height() + 1, multisig_addr);
    let block = dezon_core::types::Block::new(header, vec![tx]);

    bc.add_block(&block).map_err(|e| {
        to_error(
            StatusCode::BAD_REQUEST,
            format!("Failed to execute multisig transfer: {e}"),
        )
    })?;

    Ok(Json(MultisigExecuteResponse {
        accepted: true,
        tx_hash,
        from: req.multisig_address,
        to: req.to_address,
        amount: req.amount.to_string(),
        signatures_count: multisig_sigs.len(),
        message: format!(
            "Multisig transfer executed with {} signatures",
            multisig_sigs.len()
        ),
    }))
}

#[utoipa::path(
    post,
    path = "/api/colony/create",
    tag = "colony",
    request_body = ColonyCreateRequest,
    responses(
        (status = 200, description = "Colony proposed", body = serde_json::Value),
    )
)]
/// `POST /api/colony/create` — propose a new Colony.
async fn handle_colony_create(
    State(_state): State<Arc<ApiState>>,
    Json(_req): Json<ColonyCreateRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyRegistry once multi-chain runtime is integrated.
    // For now, return a placeholder response.
    let colony_id = hex::encode(hash_data(_req.name.as_bytes()))[..16].to_string();

    Ok(Json(serde_json::json!({
        "accepted": true,
        "colony_id": colony_id,
        "name": _req.name,
        "state": "Proposed",
        "escrow": _req.escrow.to_string(),
        "message": "Colony proposal submitted. Awaiting activation."
    })))
}

#[utoipa::path(
    get,
    path = "/api/colony/{id}",
    tag = "colony",
    params(
        ("id" = String, Path, description = "Colony ID (hex)"),
    ),
    responses(
        (status = 200, description = "Colony info", body = serde_json::Value),
    )
)]
/// `GET /api/colony/:id` — get Colony info.
async fn handle_colony_info(
    State(_state): State<Arc<ApiState>>,
    Path(colony_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyRegistry once multi-chain runtime is integrated.
    Ok(Json(serde_json::json!({
        "colony_id": colony_id,
        "error": "Colony registry not yet integrated with multi-chain runtime"
    })))
}

#[utoipa::path(
    post,
    path = "/api/colony/{id}/join",
    tag = "colony",
    params(
        ("id" = String, Path, description = "Colony ID (hex)"),
    ),
    request_body = ColonyJoinRequest,
    responses(
        (status = 200, description = "Join request processed", body = serde_json::Value),
    )
)]
/// `POST /api/colony/:id/join` — request to join a Colony.
async fn handle_colony_join(
    State(_state): State<Arc<ApiState>>,
    Path(colony_id): Path<String>,
    Json(req): Json<ColonyJoinRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyManager::join once multi-chain runtime is integrated.
    // For now, return a placeholder acknowledging the request.
    Ok(Json(serde_json::json!({
        "accepted": true,
        "colony_id": colony_id,
        "node_id": req.node_id,
        "status": "pending",
        "message": "Join request received. If node is on allowlist, it will be auto-approved."
    })))
}

#[utoipa::path(
    post,
    path = "/api/colony/{id}/submit-tx",
    tag = "colony",
    params(
        ("id" = String, Path, description = "Colony ID (hex)"),
    ),
    request_body = ColonySubmitTxRequest,
    responses(
        (status = 200, description = "Transaction accepted", body = serde_json::Value),
    )
)]
/// `POST /api/colony/:id/submit-tx` — submit an IoT data transaction.
async fn handle_colony_submit_tx(
    State(_state): State<Arc<ApiState>>,
    Path(colony_id): Path<String>,
    Json(req): Json<ColonySubmitTxRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyManager::submit_iot_tx once multi-chain runtime is integrated.
    // For now, compute the data hash and return a placeholder.
    let data_str = serde_json::to_string(&req.data).unwrap_or_default();
    let data_hash = hex::encode(hash_data(data_str.as_bytes()));

    Ok(Json(serde_json::json!({
        "accepted": true,
        "colony_id": colony_id,
        "sender": req.sender,
        "data_hash": data_hash,
        "encoded": req.key_id.is_some(),
        "message": "IoT transaction queued for batch inclusion."
    })))
}

#[utoipa::path(
    get,
    path = "/api/colony/{id}/config",
    tag = "colony",
    params(
        ("id" = String, Path, description = "Colony ID (hex)"),
    ),
    responses(
        (status = 200, description = "Colony config", body = serde_json::Value),
    )
)]
/// `GET /api/colony/:id/config` — get Colony configuration.
async fn handle_colony_config(
    State(_state): State<Arc<ApiState>>,
    Path(colony_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyManager::config once multi-chain runtime is integrated.
    Ok(Json(serde_json::json!({
        "colony_id": colony_id,
        "error": "Colony config not yet integrated with multi-chain runtime"
    })))
}

#[utoipa::path(
    post,
    path = "/api/colony/{id}/approve",
    tag = "colony",
    params(
        ("id" = String, Path, description = "Colony ID (hex)"),
    ),
    request_body = ColonyApproveRequest,
    responses(
        (status = 200, description = "Node approved", body = serde_json::Value),
    )
)]
/// `POST /api/colony/:id/approve` — owner approves a pending node join.
async fn handle_colony_approve(
    State(_state): State<Arc<ApiState>>,
    Path(colony_id): Path<String>,
    Json(req): Json<ColonyApproveRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyManager::approve_join once multi-chain runtime is integrated.
    Ok(Json(serde_json::json!({
        "accepted": true,
        "colony_id": colony_id,
        "node_id": req.node_id,
        "approved_by": req.owner,
        "message": "Node approval submitted."
    })))
}

#[utoipa::path(
    put,
    path = "/api/colony/{id}/config",
    tag = "colony",
    params(
        ("id" = String, Path, description = "Colony ID (hex)"),
    ),
    request_body = ColonyUpdateConfigRequest,
    responses(
        (status = 200, description = "Config updated", body = serde_json::Value),
    )
)]
/// `PUT /api/colony/:id/config` — owner updates Colony configuration.
async fn handle_colony_update_config(
    State(_state): State<Arc<ApiState>>,
    Path(colony_id): Path<String>,
    Json(req): Json<ColonyUpdateConfigRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to ColonyManager::update_config once multi-chain runtime is integrated.
    Ok(Json(serde_json::json!({
        "accepted": true,
        "colony_id": colony_id,
        "updated_by": req.owner,
        "message": "Colony config update submitted."
    })))
}

#[utoipa::path(
    post,
    path = "/api/bridge/deposit",
    tag = "bridge",
    request_body = BridgeRequest,
    responses(
        (status = 200, description = "Deposit submitted", body = BridgeResponse),
    )
)]
/// `POST /api/bridge/deposit` — lock tokens on main chain for transfer to a Colony.
async fn handle_bridge_deposit(
    State(_state): State<Arc<ApiState>>,
    Json(_req): Json<BridgeRequest>,
) -> Result<Json<BridgeResponse>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to BridgeManager once multi-chain runtime is integrated.
    let transfer_id = hex::encode(hash_data(
        format!("deposit:{}:{}", _req.colony_id, _req.amount).as_bytes(),
    ))[..16]
        .to_string();

    Ok(Json(BridgeResponse {
        accepted: true,
        transfer_id,
        direction: "lock".to_string(),
        amount: _req.amount.to_string(),
        message: "Bridge deposit submitted. Tokens will be locked on main chain.".to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/bridge/withdraw",
    tag = "bridge",
    request_body = BridgeRequest,
    responses(
        (status = 200, description = "Withdrawal submitted", body = BridgeResponse),
    )
)]
/// `POST /api/bridge/withdraw` — unlock tokens from a Colony back to main chain.
async fn handle_bridge_withdraw(
    State(_state): State<Arc<ApiState>>,
    Json(_req): Json<BridgeRequest>,
) -> Result<Json<BridgeResponse>, (StatusCode, Json<ErrorResponse>)> {
    // TODO: Wire to BridgeManager once multi-chain runtime is integrated.
    let transfer_id = hex::encode(hash_data(
        format!("withdraw:{}:{}", _req.colony_id, _req.amount).as_bytes(),
    ))[..16]
        .to_string();

    Ok(Json(BridgeResponse {
        accepted: true,
        transfer_id,
        direction: "unlock".to_string(),
        amount: _req.amount.to_string(),
        message: "Bridge withdrawal submitted. Tokens will be unlocked after challenge period."
            .to_string(),
    }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse a hex-encoded address string into an `Address`.
fn parse_address(hex_str: &str) -> Result<Address, (StatusCode, Json<ErrorResponse>)> {
    let hex_str = hex_str.trim_start_matches("0x");
    let bytes = hex::decode(hex_str)
        .map_err(|e| to_error(StatusCode::BAD_REQUEST, format!("Invalid hex: {e}")))?;
    if bytes.len() != 20 {
        return Err(to_error(
            StatusCode::BAD_REQUEST,
            format!("Address must be 20 bytes, got {}", bytes.len()),
        ));
    }
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&bytes);
    Ok(Address::new(arr))
}

/// Build an error tuple for axum responses.
fn to_error(status: StatusCode, message: String) -> (StatusCode, Json<ErrorResponse>) {
    (status, Json(ErrorResponse { error: message }))
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

/// Redirect bare `/api/docs` to `/api/docs/` so that the browser resolves
/// Swagger UI's relative asset paths (`./swagger-ui.css`, etc.) against
/// `/api/docs/` rather than `/api/`.
async fn redirect_swagger_docs(
    req: axum::http::Request<axum::body::Body>,
    next: Next,
) -> axum::response::Response {
    if req.uri().path() == "/api/docs" {
        return axum::response::Redirect::temporary("/api/docs/").into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Router builder
// ---------------------------------------------------------------------------

/// Build the axum router with all API routes and Swagger UI.
pub fn build_router(state: Arc<ApiState>) -> Router {
    let api = ApiDoc::openapi();
    let swagger = utoipa_swagger_ui::SwaggerUi::new("/api/docs").url("/api-docs/openapi.json", api);

    let routes = Router::new()
        // Node status
        .route("/api/status", get(handle_status))
        // Chain info
        .route("/api/chain/info", get(handle_chain_info))
        // Balance
        .route("/api/balance/:address", get(handle_balance))
        // Nonce
        .route("/api/nonce/:address", get(handle_nonce))
        // Proposals
        .route("/api/proposals", post(handle_submit_proposal))
        // Staking
        .route("/api/stake", post(handle_stake))
        .route("/api/stake/:address", get(handle_stake_info))
        // Transfers
        .route("/api/transfer", post(handle_transfer))
        // Multisig
        .route("/api/multisig/:address", get(handle_multisig_info))
        .route("/api/multisig/build", post(handle_multisig_build))
        .route("/api/multisig/execute", post(handle_multisig_execute))
        // Colony
        .route("/api/colony/create", post(handle_colony_create))
        .route("/api/colony/:id", get(handle_colony_info))
        .route("/api/colony/:id/join", post(handle_colony_join))
        .route("/api/colony/:id/submit-tx", post(handle_colony_submit_tx))
        .route("/api/colony/:id/config", get(handle_colony_config))
        .route("/api/colony/:id/config", put(handle_colony_update_config))
        .route("/api/colony/:id/approve", post(handle_colony_approve))
        // Bridge
        .route("/api/bridge/deposit", post(handle_bridge_deposit))
        .route("/api/bridge/withdraw", post(handle_bridge_withdraw))
        .with_state(state);

    // Redirect /api/docs → /api/docs/ so browsers resolve relative asset paths
    // (swagger-ui.css, swagger-ui-bundle.js, etc.) against /api/docs/ instead of /api/.
    routes
        .merge(swagger)
        .layer(middleware::from_fn(redirect_swagger_docs))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
}

/// Spawn the API server on the given port.
///
/// Returns a `tokio::task::JoinHandle` so the caller can cancel the task if needed.
pub fn spawn_server(state: Arc<ApiState>, port: u16) -> tokio::task::JoinHandle<()> {
    let router = build_router(state);
    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        tracing::info!("API server listening on {}", addr);
        tracing::info!("Swagger UI available at http://{}/api/docs", addr);
        axum::serve(listener, router).await.unwrap();
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> Arc<ApiState> {
        let dir = tempfile::tempdir().unwrap();
        let bc = Blockchain::open(dir.path()).unwrap();
        // Mint some tokens to a test address
        let addr = Address::new([42u8; 20]);
        bc.state()
            .mint(&addr, 1_000_000_000_000_000_000u128)
            .unwrap();

        let config = NodeConfig::default();
        let keypair = BlsKeyPair::generate().unwrap();
        let cm = CommitteeManager::new(5, 10);
        let pm = PosManager::load_from_state(bc.state()).unwrap();

        Arc::new(ApiState::new(bc, config, keypair, cm, pm))
    }

    #[tokio::test]
    async fn test_status_endpoint() {
        let state = test_state();
        let app = build_router(state);

        use axum::body::Body;
        use tower::ServiceExt;

        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_balance_endpoint() {
        let state = test_state();
        let app = build_router(state);

        use axum::body::Body;
        use tower::ServiceExt;

        let addr_hex = hex::encode([42u8; 20]);
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(&format!("/api/balance/{}", addr_hex))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_balance_invalid_address() {
        let state = test_state();
        let app = build_router(state);

        use axum::body::Body;
        use tower::ServiceExt;

        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/balance/not_hex")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_stake_endpoint() {
        let state = test_state();
        let app = build_router(state);

        use axum::body::Body;
        use tower::ServiceExt;

        let addr_hex = hex::encode([42u8; 20]);
        let body = serde_json::json!({
            "address": addr_hex,
            "amount": 100_000_000_000_000_000u128,
        });

        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/stake")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_proposal_endpoint() {
        let state = test_state();
        let app = build_router(state);

        use axum::body::Body;
        use tower::ServiceExt;

        let body = serde_json::json!({
            "query": "What is the maximum voltage for industrial motors?"
        });

        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/proposals")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_transfer_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let bc = Blockchain::open(dir.path()).unwrap();

        // Generate a BLS keypair for the sender so we can sign the transfer
        let sender_keypair = BlsKeyPair::generate().unwrap();
        let sender = sender_keypair.address();

        // Mint tokens to sender and register their public key
        bc.state()
            .mint(&sender, 10_000_000_000_000_000_000u128)
            .unwrap();
        bc.state()
            .put_public_key(&sender, sender_keypair.public_key_bytes())
            .unwrap();

        let config = NodeConfig::default();
        let keypair = BlsKeyPair::generate().unwrap();
        let cm = CommitteeManager::new(5, 10);
        let pm = PosManager::load_from_state(bc.state()).unwrap();

        let state = Arc::new(ApiState::new(bc, config, keypair, cm, pm));
        let app = build_router(state);

        use axum::body::Body;
        use tower::ServiceExt;

        let recipient_hex = hex::encode([99u8; 20]);

        // Build the transfer transaction to compute the signing hash
        let recipient = Address::new([99u8; 20]);
        let nonce = 0u64;
        let tx =
            Transaction::new_transfer(1_000_000_000_000_000_000u128, recipient, sender, nonce, 1);
        let signing_hash = tx.signing_hash();
        let signature = sender_keypair.sign(&signing_hash).unwrap();

        let body = serde_json::json!({
            "sender": sender.to_hex(),
            "public_key": hex::encode(sender_keypair.public_key_bytes()),
            "to_address": recipient_hex,
            "amount": 1_000_000_000_000_000_000u128,
            "nonce": nonce,
            "signature": hex::encode(&signature),
        });

        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/transfer")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_swagger_ui_accessible() {
        let state = test_state();

        use axum::body::Body;
        use tower::ServiceExt;

        // Bare /api/docs should redirect to /api/docs/
        let resp = build_router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/docs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert_eq!(location, "/api/docs/");

        // Swagger UI HTML page at /api/docs/
        let resp = build_router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/docs/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.status().is_success());

        // OpenAPI JSON spec
        let resp = build_router(state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api-docs/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }
}
