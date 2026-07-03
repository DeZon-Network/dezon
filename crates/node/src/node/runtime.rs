use anyhow::{Context, Result};
/// Main node runtime – spawns the P2P swarm and manages the event loop.
///
/// The runtime:
/// 1. Initializes the libp2p transport and swarm
/// 2. Subscribes to gossipsub topics
/// 3. Connects to bootstrap peers
/// 4. Runs the main event loop (P2P events, consensus ticks, block timeouts)
/// 5. Handles graceful shutdown via Ctrl+C
use dezon_core::chain::blockchain::Blockchain;
use dezon_core::consensus::committee::CommitteeManager;
use dezon_core::consensus::pos::PosManager;
use dezon_core::crypto::bls::BlsKeyPair;
use dezon_core::types::{NodeConfig, NodeType, RAGProposal};
use dezon_p2p::behavior::{DezonBehaviour, DirectRequestMessage, DirectResponseMessage};
use dezon_p2p::gossip::{publish_proposal, GossipPayload};
use dezon_p2p::network_event::{process_swarm_event, NetworkEvent};
use futures::StreamExt;
use libp2p::{Multiaddr, PeerId, Swarm};
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

/// Channel message types for inter-task communication.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum NodeCommand {
    /// Submit a RAG proposal to the network.
    SubmitProposal {
        proposal: RAGProposal,
        respond_to: mpsc::Sender<Result<()>>,
    },
    /// Get the current chain status.
    GetStatus {
        respond_to: mpsc::Sender<NodeStatus>,
    },
    /// Get current peers.
    GetPeers {
        respond_to: mpsc::Sender<Vec<PeerId>>,
    },
    /// Shut down the node.
    Shutdown,
}

/// Node status info.
#[derive(Debug, Clone)]
pub struct NodeStatus {
    pub node_type: NodeType,
    pub peer_id: String,
    pub chain_height: u64,
    pub peer_count: usize,
    pub is_validator: bool,
}

/// Shared state accessible across tasks.
pub struct SharedState {
    pub blockchain: Arc<RwLock<Blockchain>>,
    pub config: NodeConfig,
    pub keypair: BlsKeyPair,
    pub committee_manager: Arc<RwLock<CommitteeManager>>,
    pub pos_manager: Arc<RwLock<PosManager>>,
}

/// Build and run the P2P swarm.
pub async fn run_node(
    config: NodeConfig,
    keypair: BlsKeyPair,
    mut command_rx: mpsc::Receiver<NodeCommand>,
) -> Result<()> {
    config.ensure_dirs()?;

    // Initialize blockchain
    let blockchain = Blockchain::open(&config.data_dir).context("Failed to open blockchain")?;

    // Initialize consensus
    let committee_manager =
        CommitteeManager::new(config.committee_size, config.committee_rotation_interval);
    let pos_manager = PosManager::load_from_state(blockchain.state())?;

    // Create shared state
    let shared_state = Arc::new(SharedState {
        blockchain: Arc::new(RwLock::new(blockchain)),
        config: config.clone(),
        keypair: keypair.clone(),
        committee_manager: Arc::new(RwLock::new(committee_manager)),
        pos_manager: Arc::new(RwLock::new(pos_manager)),
    });

    // Spawn the HTTP API server, sharing the same state as the P2P runtime.
    {
        let api_state = dezon_api::server::ApiState {
            blockchain: shared_state.blockchain.clone(),
            config: shared_state.config.clone(),
            keypair: shared_state.keypair.clone(),
            committee_manager: shared_state.committee_manager.clone(),
            pos_manager: shared_state.pos_manager.clone(),
        };
        dezon_api::server::spawn_server(Arc::new(api_state), config.api_port);
    }

    // Create libp2p swarm with the new 0.55 SwarmBuilder API.
    // We generate a fresh libp2p identity (separate from the BLS keypair used
    // for chain consensus). The public key is passed to DezonBehaviour for the
    // Identify protocol.
    let mut swarm = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )?
        .with_quic()
        .with_behaviour(|key| {
            // Pass the full keypair so gossipsub can sign messages
            // (required by ValidationMode::Strict).
            DezonBehaviour::new(key.clone())
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })
        })?
        .build();

    let local_peer_id = *swarm.local_peer_id();
    info!("Node starting with PeerId: {}", local_peer_id);

    // Subscribe to gossip topics
    swarm.behaviour_mut().subscribe_topics();

    // Listen on configured port.
    // NB: no trailing '/' — libp2p's multiaddr parser treats a trailing slash
    // as an empty protocol token and rejects it with "unknown protocol string:".
    let listen_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", config.port)
        .parse()
        .context("Invalid listen address")?;
    swarm
        .listen_on(listen_addr)
        .context("Failed to listen on configured port")?;

    // Connect to bootstrap peers
    for peer_addr in &config.peers {
        match peer_addr.parse::<Multiaddr>() {
            Ok(addr) => {
                if let Err(e) = swarm.dial(addr) {
                    warn!("Failed to dial peer {}: {}", peer_addr, e);
                }
            }
            Err(e) => warn!("Invalid peer address {}: {}", peer_addr, e),
        }
    }

    info!(
        "Node running: type={}, peer={}, port={}",
        config.node_type, local_peer_id, config.port
    );

    // Main event loop
    let mut block_timeout =
        tokio::time::interval(tokio::time::Duration::from_secs(config.block_timeout_secs));

    loop {
        tokio::select! {
            // Handle P2P events
            event = swarm.select_next_some() => {
                let events = process_swarm_event(event);
                for event in events {
                    handle_network_event(event, &shared_state, &mut swarm).await;
                }
            }

            // Handle CLI commands
            cmd = command_rx.recv() => {
                match cmd {
                    Some(NodeCommand::SubmitProposal { proposal, respond_to }) => {
                        let result = handle_submit_proposal(&shared_state, &mut swarm, proposal).await;
                        drop(respond_to.send(result));
                    }
                    Some(NodeCommand::GetStatus { respond_to }) => {
                        let bc = shared_state.blockchain.read().await;
                        let status = NodeStatus {
                            node_type: shared_state.config.node_type.clone(),
                            peer_id: local_peer_id.to_string(),
                            chain_height: bc.height(),
                            peer_count: 0,
                            is_validator: shared_state.config.is_validator(),
                        };
                        drop(respond_to.send(status));
                    }
                    Some(NodeCommand::GetPeers { respond_to }) => {
                        drop(respond_to.send(Vec::new()));
                    }
                    Some(NodeCommand::Shutdown) | None => {
                        info!("Shutting down node...");
                        break;
                    }
                }
            }

            // Block timeout tick (consensus)
            _ = block_timeout.tick() => {
                handle_block_timeout(&shared_state, &mut swarm).await;
            }
        }
    }

    Ok(())
}

/// Handle a network event from the swarm.
async fn handle_network_event(
    event: NetworkEvent,
    state: &Arc<SharedState>,
    swarm: &mut Swarm<DezonBehaviour>,
) {
    match event {
        NetworkEvent::GossipMessage {
            topic,
            payload,
            source: _,
        } => {
            handle_gossip(&topic, payload, state, swarm).await;
        }
        NetworkEvent::DirectRequest {
            peer,
            request,
            channel,
        } => {
            handle_direct_request(&peer, request, channel, state, swarm);
        }
        NetworkEvent::PeerConnected { peer_id } => {
            debug!("Peer connected: {}", peer_id);
        }
        NetworkEvent::PeerDisconnected { peer_id } => {
            debug!("Peer disconnected: {}", peer_id);
        }
        NetworkEvent::PeerDiscovered { peer_id, addresses } => {
            debug!(
                "Peer discovered: {} with {} addresses",
                peer_id,
                addresses.len()
            );
        }
        _ => {}
    }
}

/// Handle a gossip message.
async fn handle_gossip(
    _topic: &str,
    payload: GossipPayload,
    state: &Arc<SharedState>,
    _swarm: &mut Swarm<DezonBehaviour>,
) {
    match payload {
        GossipPayload::Block(data) => match dezon_p2p::gossip::deserialize_block(&data) {
            Ok(block) => {
                let mut bc = state.blockchain.write().await;
                if bc.height() < block.height() {
                    match bc.add_block(&block) {
                        Ok(()) => info!("Block accepted from gossip: height={}", block.height()),
                        Err(e) => warn!("Block rejected: {}", e),
                    }
                }
            }
            Err(e) => warn!("Failed to deserialize block: {}", e),
        },
        GossipPayload::Proposal(data) => {
            match dezon_p2p::gossip::deserialize_proposal(&data) {
                Ok(proposal) => {
                    debug!(
                        "Proposal received: query={}",
                        &proposal.query[..50.min(proposal.query.len())]
                    );
                    if state.config.is_validator() {
                        // TODO: Spawn RAG validation task
                    }
                }
                Err(e) => warn!("Failed to deserialize proposal: {}", e),
            }
        }
        GossipPayload::Committee(data) => match dezon_p2p::gossip::deserialize_committee(&data) {
            Ok(committee) => {
                info!(
                    "Committee announcement: {} members at height {}",
                    committee.size(),
                    committee.formation_height
                );
                let cm = state.committee_manager.write().await;
                let _ = cm.current_committee();
            }
            Err(e) => warn!("Failed to deserialize committee: {}", e),
        },
    }
}

/// Handle a direct request from a peer.
fn handle_direct_request(
    _peer: &PeerId,
    request: DirectRequestMessage,
    channel: libp2p::request_response::ResponseChannel<DirectResponseMessage>,
    state: &Arc<SharedState>,
    swarm: &mut Swarm<DezonBehaviour>,
) {
    let response = match request.request_type.as_str() {
        "status_request" => dezon_p2p::gossip::make_response(
            serde_json::to_vec(&serde_json::json!({
                "node_type": format!("{}", state.config.node_type),
                "chain_height": 0,
            }))
            .unwrap_or_default(),
        ),
        _ => dezon_p2p::gossip::make_error_response(&format!(
            "Unknown request type: {}",
            request.request_type
        )),
    };

    // `send_response` lives on the behaviour, accessed via `swarm.behaviour_mut()`.
    let _ = swarm.behaviour_mut().send_response(channel, response);
}

/// Handle a proposal submission from CLI.
async fn handle_submit_proposal(
    _state: &Arc<SharedState>,
    swarm: &mut Swarm<DezonBehaviour>,
    proposal: RAGProposal,
) -> Result<()> {
    info!(
        "Submitting proposal: {}",
        &proposal.query[..50.min(proposal.query.len())]
    );
    publish_proposal(swarm.behaviour_mut(), &proposal)?;
    Ok(())
}

/// Handle block timeout (consensus tick).
async fn handle_block_timeout(state: &Arc<SharedState>, _swarm: &mut Swarm<DezonBehaviour>) {
    let bc = state.blockchain.read().await;
    let height = bc.height();

    let cm = state.committee_manager.write().await;
    if cm.needs_rotation(height) {
        info!("Committee rotation needed at height {}", height);
    }
}
