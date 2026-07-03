use crate::node::runtime::NodeCommand;
use anyhow::Result;
/// Light node implementation.
///
/// A light node:
/// - Can propose RAG tasks via the network
/// - Stores only the last 100 blocks
/// - Runs minimal P2P (gossipsub + request-response)
/// - Does NOT stake or participate in committees
/// - Lower resource usage than full/validator nodes
use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::types::NodeConfig;
use tokio::sync::mpsc;

/// Start a light node with the given configuration and keypair.
pub async fn run_light_node(
    config: NodeConfig,
    keypair: BlsKeyPair,
    command_rx: mpsc::Receiver<NodeCommand>,
) -> Result<()> {
    tracing::info!("Starting light node on port {}", config.port);
    crate::node::runtime::run_node(config, keypair, command_rx).await
}
