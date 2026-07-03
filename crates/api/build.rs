/// Build script: regenerates `../../docs/openapi.json` from the utoipa-derived spec.
///
/// The spec is written relative to the crate's `Cargo.toml` so that
/// `cargo build` (or `cargo test`) always keeps the file up to date.
use std::env;
use std::path::Path;
use utoipa::OpenApi;

fn main() {
    let out_dir = env::var("OUT_DIR").unwrap();

    // utoipa-gen re-derives the OpenApi spec at build time.
    // We reference the same types and paths declared in the library's
    // #[derive(OpenApi)] attribute so the output stays in sync.
    #[derive(utoipa::OpenApi)]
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
            // The actual handler bodies are in the library — utoipa-gen only
            // needs the function *paths* to exist at the type level. We list the
            // same paths as the library's ApiDoc so that schemas and operations
            // stay consistent.
            crate::build_spec::handle_status,
            crate::build_spec::handle_chain_info,
            crate::build_spec::handle_balance,
            crate::build_spec::handle_nonce,
            crate::build_spec::handle_submit_proposal,
            crate::build_spec::handle_stake,
            crate::build_spec::handle_stake_info,
            crate::build_spec::handle_transfer,
            crate::build_spec::handle_multisig_info,
            crate::build_spec::handle_multisig_build,
            crate::build_spec::handle_multisig_execute,
            crate::build_spec::handle_colony_create,
            crate::build_spec::handle_colony_info,
            crate::build_spec::handle_colony_join,
            crate::build_spec::handle_colony_submit_tx,
            crate::build_spec::handle_colony_config_get,
            crate::build_spec::handle_colony_config_put,
            crate::build_spec::handle_colony_approve,
            crate::build_spec::handle_bridge_deposit,
            crate::build_spec::handle_bridge_withdraw,
        ),
        components(
            schemas(
                crate::build_spec::StatusResponse,
                crate::build_spec::ChainInfoResponse,
                crate::build_spec::BalanceResponse,
                crate::build_spec::NonceResponse,
                crate::build_spec::ProposalRequest,
                crate::build_spec::ProposalResponse,
                crate::build_spec::StakeRequest,
                crate::build_spec::StakeResponse,
                crate::build_spec::StakeInfoResponse,
                crate::build_spec::TransferRequest,
                crate::build_spec::TransferResponse,
                crate::build_spec::MultisigInfoResponse,
                crate::build_spec::MultisigBuildRequest,
                crate::build_spec::MultisigBuildResponse,
                crate::build_spec::MultisigExecuteRequest,
                crate::build_spec::MultisigExecuteSig,
                crate::build_spec::MultisigExecuteResponse,
                crate::build_spec::ColonyCreateRequest,
                crate::build_spec::ColonyInfoResponse,
                crate::build_spec::ColonyJoinRequest,
                crate::build_spec::ColonySubmitTxRequest,
                crate::build_spec::ColonyApproveRequest,
                crate::build_spec::ColonyUpdateConfigRequest,
                crate::build_spec::BridgeRequest,
                crate::build_spec::BridgeResponse,
                crate::build_spec::ErrorResponse,
            )
        )
    )]
    struct BuildApiDoc;

    // Apply the same metadata as SecurityAddon in the library.
    let mut spec = BuildApiDoc::openapi();
    spec.info.title = "Dezon Blockchain API".to_string();
    spec.info.description = Some(
        "REST API for the Dezon blockchain node. Provides endpoints for chain queries, \
         token transfers, RAG proposals, staking, multisig treasury operations, \
         sub-chain management, and cross-chain bridging."
            .to_string(),
    );
    spec.info.version = "0.2.0".to_string();

    let json = serde_json::to_string_pretty(&spec).expect("Failed to serialize OpenAPI spec");

    // Write to OUT_DIR (standard cargo build script location).
    let out_path = Path::new(&out_dir).join("openapi.json");
    std::fs::write(&out_path, &json).expect("Failed to write openapi.json");

    // Also write to docs/openapi.json in the workspace root.
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let docs_path = Path::new(&manifest_dir)
        .join("..")
        .join("..")
        .join("docs")
        .join("openapi.json");
    if let Some(parent) = docs_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(&docs_path, &json).expect("Failed to write docs/openapi.json");

    // Re-run if this build script or the library source changes.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/server.rs");
}

/// Placeholder module — utoipa-gen resolves the paths against the library's
/// actual types at compile time via crate-internal references.
/// This module is never instantiated; it only exists so that the #[openapi(..)]
/// attribute above can reference qualified paths that utoipa understands.
#[allow(dead_code, unused_imports)]
mod build_spec {
    use axum::{
        extract::{Path, State},
        http::StatusCode,
        Json,
    };
    use serde::{Deserialize, Serialize};
    use std::sync::Arc;
    use tokio::sync::RwLock;

    use dezon_core::chain::blockchain::Blockchain;
    use dezon_core::consensus::committee::CommitteeManager;
    use dezon_core::consensus::pos::PosManager;
    use dezon_core::crypto::bls::BlsKeyPair;
    use dezon_core::types::Address;
    use dezon_core::types::{BlockHeader, MultisigPayload, MultisigSig, NodeConfig, Transaction};

    pub struct ApiState;

    // ---- Response / Request types (mirrors from server.rs) ----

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
        pub query: String,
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
        pub address: String,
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
        pub lock_height: u64,
        pub unlock_height: u64,
        pub active: bool,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct TransferRequest {
        pub sender: String,
        pub public_key: String,
        pub to_address: String,
        pub amount: u128,
        pub nonce: u64,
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
        pub signers: Vec<String>,
        pub threshold: usize,
        pub nonce: u64,
        pub balance: String,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct MultisigBuildRequest {
        pub multisig_address: String,
        pub to_address: String,
        pub amount: u128,
    }

    #[derive(Serialize, utoipa::ToSchema)]
    pub struct MultisigBuildResponse {
        pub accepted: bool,
        pub multisig_address: String,
        pub to_address: String,
        pub amount: String,
        pub nonce: u64,
        pub signing_hash: String,
        pub message: String,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct MultisigExecuteRequest {
        pub multisig_address: String,
        pub to_address: String,
        pub amount: u128,
        pub signatures: Vec<MultisigExecuteSig>,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct MultisigExecuteSig {
        pub signer_index: usize,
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

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct ColonyCreateRequest {
        pub owner: String,
        pub config: serde_json::Value,
    }

    #[derive(Serialize, utoipa::ToSchema)]
    pub struct ColonyInfoResponse {
        pub colony_id: String,
        pub owner: String,
        pub state: String,
        pub config: serde_json::Value,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct ColonyJoinRequest {
        pub colony_id: String,
        pub node_id: String,
        pub public_key: String,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct ColonySubmitTxRequest {
        pub colony_id: String,
        pub device_id: String,
        pub data_type: String,
        pub payload: String,
        pub encoding_key: Option<String>,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct ColonyApproveRequest {
        pub colony_id: String,
        pub node_id: String,
        pub approved: bool,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct ColonyUpdateConfigRequest {
        pub owner: String,
        pub config: serde_json::Value,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    pub struct BridgeRequest {
        pub colony_id: String,
        pub direction: String,
        pub amount: u128,
        pub recipient: String,
    }

    #[derive(Serialize, utoipa::ToSchema)]
    pub struct BridgeResponse {
        pub accepted: bool,
        pub transfer_id: String,
        pub direction: String,
        pub amount: String,
        pub message: String,
    }

    #[derive(Serialize, utoipa::ToSchema)]
    pub struct ErrorResponse {
        pub error: String,
    }

    // ---- Placeholder handler stubs (only type-level, never called) ----

    type S = Arc<ApiState>;
    type E = (StatusCode, Json<ErrorResponse>);

    #[utoipa::path(get, path = "/api/status", tag = "status", responses((status = 200, body = StatusResponse)))]
    pub async fn handle_status(_: State<S>) -> Json<StatusResponse> {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/chain/info", tag = "chain", responses((status = 200, body = ChainInfoResponse)))]
    pub async fn handle_chain_info(_: State<S>) -> (StatusCode, Json<ChainInfoResponse>) {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/balance/{address}", tag = "balance", params(("address" = String, Path)), responses((status = 200, body = BalanceResponse)))]
    pub async fn handle_balance(_: State<S>, _: Path<String>) -> Result<Json<BalanceResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/nonce/{address}", tag = "nonce", params(("address" = String, Path)), responses((status = 200, body = NonceResponse)))]
    pub async fn handle_nonce(_: State<S>, _: Path<String>) -> Result<Json<NonceResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/proposals", tag = "proposals", request_body = ProposalRequest, responses((status = 200, body = ProposalResponse)))]
    pub async fn handle_submit_proposal(
        _: State<S>,
        _: Json<ProposalRequest>,
    ) -> Result<Json<ProposalResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/stake", tag = "staking", request_body = StakeRequest, responses((status = 200, body = StakeResponse)))]
    pub async fn handle_stake(
        _: State<S>,
        _: Json<StakeRequest>,
    ) -> Result<Json<StakeResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/stake/{address}", tag = "staking", params(("address" = String, Path)), responses((status = 200, body = StakeInfoResponse)))]
    pub async fn handle_stake_info(
        _: State<S>,
        _: Path<String>,
    ) -> Result<Json<StakeInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/transfer", tag = "transfers", request_body = TransferRequest, responses((status = 200, body = TransferResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_transfer(
        _: State<S>,
        _: Json<TransferRequest>,
    ) -> Result<Json<TransferResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/multisig/{address}", tag = "multisig", params(("address" = String, Path)), responses((status = 200, body = MultisigInfoResponse), (status = 404, body = ErrorResponse)))]
    pub async fn handle_multisig_info(
        _: State<S>,
        _: Path<String>,
    ) -> Result<Json<MultisigInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/multisig/build", tag = "multisig", request_body = MultisigBuildRequest, responses((status = 200, body = MultisigBuildResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_multisig_build(
        _: State<S>,
        _: Json<MultisigBuildRequest>,
    ) -> Result<Json<MultisigBuildResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/multisig/execute", tag = "multisig", request_body = MultisigExecuteRequest, responses((status = 200, body = MultisigExecuteResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_multisig_execute(
        _: State<S>,
        _: Json<MultisigExecuteRequest>,
    ) -> Result<Json<MultisigExecuteResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/colony/create", tag = "colony", request_body = ColonyCreateRequest, responses((status = 200, body = ColonyInfoResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_colony_create(
        _: State<S>,
        _: Json<ColonyCreateRequest>,
    ) -> Result<Json<ColonyInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/colony/{id}", tag = "colony", params(("id" = String, Path)), responses((status = 200, body = ColonyInfoResponse), (status = 404, body = ErrorResponse)))]
    pub async fn handle_colony_info(
        _: State<S>,
        _: Path<String>,
    ) -> Result<Json<ColonyInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/colony/{id}/join", tag = "colony", params(("id" = String, Path)), request_body = ColonyJoinRequest, responses((status = 200, body = ColonyInfoResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_colony_join(
        _: State<S>,
        _: Path<String>,
        _: Json<ColonyJoinRequest>,
    ) -> Result<Json<ColonyInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/colony/{id}/submit-tx", tag = "colony", params(("id" = String, Path)), request_body = ColonySubmitTxRequest, responses((status = 200, body = ColonyInfoResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_colony_submit_tx(
        _: State<S>,
        _: Path<String>,
        _: Json<ColonySubmitTxRequest>,
    ) -> Result<Json<ColonyInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(get, path = "/api/colony/{id}/config", tag = "colony", params(("id" = String, Path)), responses((status = 200, body = serde_json::Value)))]
    pub async fn handle_colony_config_get(
        _: State<S>,
        _: Path<String>,
    ) -> Result<Json<serde_json::Value>, E> {
        unimplemented!()
    }

    #[utoipa::path(put, path = "/api/colony/{id}/config", tag = "colony", params(("id" = String, Path)), request_body = ColonyUpdateConfigRequest, responses((status = 200, body = ColonyInfoResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_colony_config_put(
        _: State<S>,
        _: Path<String>,
        _: Json<ColonyUpdateConfigRequest>,
    ) -> Result<Json<ColonyInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/colony/{id}/approve", tag = "colony", params(("id" = String, Path)), request_body = ColonyApproveRequest, responses((status = 200, body = ColonyInfoResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_colony_approve(
        _: State<S>,
        _: Path<String>,
        _: Json<ColonyApproveRequest>,
    ) -> Result<Json<ColonyInfoResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/bridge/deposit", tag = "bridge", request_body = BridgeRequest, responses((status = 200, body = BridgeResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_bridge_deposit(
        _: State<S>,
        _: Json<BridgeRequest>,
    ) -> Result<Json<BridgeResponse>, E> {
        unimplemented!()
    }

    #[utoipa::path(post, path = "/api/bridge/withdraw", tag = "bridge", request_body = BridgeRequest, responses((status = 200, body = BridgeResponse), (status = 400, body = ErrorResponse)))]
    pub async fn handle_bridge_withdraw(
        _: State<S>,
        _: Json<BridgeRequest>,
    ) -> Result<Json<BridgeResponse>, E> {
        unimplemented!()
    }
}
