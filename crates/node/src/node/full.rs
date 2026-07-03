use crate::node::runtime::NodeCommand;
use anyhow::Result;
/// Full node implementation.
///
/// A full node:
/// - Maintains the complete chain history
/// - Participates in gossip propagation
/// - Runs complete RAG validation
/// - Does NOT stake or participate in committees
/// - Serves block and transaction data to light nodes
use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::types::NodeConfig;
use tokio::sync::mpsc;

/// Start a full node with the given configuration and keypair.
pub async fn run_full_node(
    config: NodeConfig,
    keypair: BlsKeyPair,
    command_rx: mpsc::Receiver<NodeCommand>,
) -> Result<()> {
    tracing::info!("Starting full node on port {}", config.port);
    crate::node::runtime::run_node(config, keypair, command_rx).await
}
