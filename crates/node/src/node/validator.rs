use crate::node::runtime::NodeCommand;
use anyhow::Result;
/// Validator node implementation.
///
/// A validator node:
/// - Everything a full node does
/// - PLUS: can stake tokens and participate in committees
/// - PLUS: validates RAG proposals
/// - PLUS: can propose blocks when selected
/// - PLUS: participates in BLS signature aggregation
/// - Has the highest resource requirements
use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::types::NodeConfig;
use tokio::sync::mpsc;

/// Start a validator node with the given configuration and keypair.
pub async fn run_validator_node(
    config: NodeConfig,
    keypair: BlsKeyPair,
    command_rx: mpsc::Receiver<NodeCommand>,
) -> Result<()> {
    tracing::info!("Starting validator node on port {}", config.port);
    crate::node::runtime::run_node(config, keypair, command_rx).await
}
