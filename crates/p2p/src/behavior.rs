//! Composite NetworkBehaviour combining all P2P protocols.
//!
//! Wraps:
//! - Gossipsub for block/proposal/committee propagation
//! - Request-Response for direct peer queries (block sync, tx sync, committee sync)
//! - mDNS for local network peer discovery
//! - Identify for peer information exchange
//! - Ping for liveness checks

use libp2p::{
    gossipsub::{self, Behaviour as Gossipsub, ConfigBuilder as GossipsubConfigBuilder, MessageId},
    identify::{Behaviour as Identify, Config as IdentifyConfig},
    identity::Keypair,
    mdns::tokio::Behaviour as MdnsBehaviour,
    mdns::Config as MdnsConfig,
    ping::{Behaviour as PingBehaviour, Config as PingConfig},
    request_response::{
        self, Behaviour as RequestResponse, Config as RequestResponseConfig, ProtocolSupport,
        ResponseChannel,
    },
    swarm::NetworkBehaviour,
    PeerId, StreamProtocol,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Request/response protocol name for Dezon direct messaging.
pub const DEZON_PROTOCOL: StreamProtocol = StreamProtocol::new("/dezon/req/1.0.0");

/// Gossipsub topic names. Topics are namespaced per-chain in Phase 5
/// (e.g. `dezon-blocks:<chain_id_hex>`), but these base names remain the
/// defaults for the main chain.
pub const BLOCK_TOPIC: &str = "dezon-blocks";
pub const PROPOSAL_TOPIC: &str = "dezon-proposals";
pub const COMMITTEE_TOPIC: &str = "dezon-committee";

/// A direct request message between peers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectRequestMessage {
    /// Request type: "block_request", "tx_request", "committee_request", "status_request", "submit_proposal"
    pub request_type: String,
    /// Serialized request data.
    pub data: Vec<u8>,
}

/// A direct response message between peers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectResponseMessage {
    /// Whether the request was successful.
    pub success: bool,
    /// Serialized response data.
    pub data: Vec<u8>,
    /// Error message if unsuccessful.
    pub error: Option<String>,
}

/// Composite behaviour for the Dezon P2P network.
#[derive(NetworkBehaviour)]
pub struct DezonBehaviour {
    /// Gossipsub for broadcasting blocks, proposals, committee messages.
    pub gossipsub: Gossipsub,

    /// Request-response for direct peer communication.
    pub request_response: RequestResponse<DezonCodec>,

    /// mDNS for local discovery.
    pub mdns: MdnsBehaviour,

    /// Identify protocol for peer info.
    pub identify: Identify,

    /// Ping for liveness.
    pub ping: PingBehaviour,
}

/// Codec for the request-response protocol.
///
/// Uses length-prefixed bincode serialization over the wire. Cap'n Proto
/// encoding of inner payloads is layered on top (Phase 8).
#[derive(Clone)]
pub struct DezonCodec {
    phantom: std::marker::PhantomData<()>,
}

impl DezonCodec {
    pub fn new() -> Self {
        Self {
            phantom: std::marker::PhantomData,
        }
    }
}

impl Default for DezonCodec {
    fn default() -> Self {
        Self::new()
    }
}

/// Length-prefix byte width for framed request/response messages.
const LEN_PREFIX_BYTES: usize = 4;

#[async_trait::async_trait]
impl request_response::Codec for DezonCodec {
    type Protocol = StreamProtocol;
    type Request = DirectRequestMessage;
    type Response = DirectResponseMessage;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> std::io::Result<Self::Request>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_lp_bincode(io).await
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> std::io::Result<Self::Response>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_lp_bincode(io).await
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_lp_bincode(io, &req).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_lp_bincode(io, &res).await
    }
}

/// Read a length-prefixed bincode message from an async reader.
async fn read_lp_bincode<T, R>(io: &mut T) -> std::io::Result<R>
where
    T: futures::AsyncRead + Unpin,
    R: serde::de::DeserializeOwned,
{
    use futures::AsyncReadExt;
    let mut len_buf = [0u8; LEN_PREFIX_BYTES];
    io.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 64 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    bincode::deserialize(&buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Write a length-prefixed bincode message to an async writer.
async fn write_lp_bincode<T, W>(io: &mut T, msg: &W) -> std::io::Result<()>
where
    T: futures::AsyncWrite + Unpin,
    W: serde::Serialize,
{
    use futures::AsyncWriteExt;
    let data = bincode::serialize(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let len = data.len() as u32;
    io.write_all(&len.to_be_bytes()).await?;
    io.write_all(&data).await?;
    io.close().await?;
    Ok(())
}

impl DezonBehaviour {
    /// Create a new Dezon composite behaviour.
    ///
    /// `local_keypair` is the node's libp2p identity keypair. It is used:
    ///   - by Gossipsub to **sign** published messages, which is required for
    ///     `ValidationMode::Strict` to accept our own and peers' messages; and
    ///   - by the Identify protocol to advertise our identity to peers.
    pub fn new(local_keypair: Keypair) -> anyhow::Result<Self> {
        let local_public_key = local_keypair.public();
        let local_peer_id = PeerId::from_public_key(&local_public_key);

        // Gossipsub configuration
        let gossipsub_config = GossipsubConfigBuilder::default()
            .heartbeat_interval(std::time::Duration::from_secs(10))
            .validation_mode(gossipsub::ValidationMode::Strict)
            .message_id_fn(|message: &gossipsub::Message| {
                // Use message ID from content hash for deduplication
                MessageId::from(message.data.clone())
            })
            .build()
            .map_err(|e| anyhow::anyhow!("Gossipsub config error: {}", e))?;

        // Signed authenticity is mandatory under ValidationMode::Strict: it
        // makes gossipsub sign outgoing messages and verify incoming ones.
        // (`Anonymous`/`Author` would be rejected at construction time.)
        let gossipsub = Gossipsub::new(
            gossipsub::MessageAuthenticity::Signed(local_keypair),
            gossipsub_config,
        )
        .map_err(|e| anyhow::anyhow!("Gossipsub creation error: {}", e))?;

        // Request-response configuration
        let rr_config = RequestResponseConfig::default();
        let rr_protocol = (DEZON_PROTOCOL, ProtocolSupport::Full);
        let request_response = RequestResponse::new([rr_protocol], rr_config);

        // mDNS for local discovery (tokio variant for async-std compatibility)
        let mdns = MdnsBehaviour::new(MdnsConfig::default(), local_peer_id)
            .map_err(|e| anyhow::anyhow!("mDNS error: {}", e))?;

        // Identify — advertise our protocol version and public key
        let identify = Identify::new(IdentifyConfig::new(
            "/dezon/1.0.0".to_string(),
            local_public_key,
        ));

        // Ping
        let ping =
            PingBehaviour::new(PingConfig::new().with_interval(std::time::Duration::from_secs(15)));

        Ok(Self {
            gossipsub,
            request_response,
            mdns,
            identify,
            ping,
        })
    }

    /// Subscribe to all default gossipsub topics (main chain).
    pub fn subscribe_topics(&mut self) -> Vec<gossipsub::TopicHash> {
        let mut topics = Vec::new();
        for topic_name in [BLOCK_TOPIC, PROPOSAL_TOPIC, COMMITTEE_TOPIC] {
            let topic = gossipsub::IdentTopic::new(topic_name);
            let hash = topic.hash();
            match self.gossipsub.subscribe(&topic) {
                Ok(true) => {
                    debug!("Subscribed to topic: {}", topic_name);
                    topics.push(hash);
                }
                Ok(false) => warn!("Already subscribed to topic: {}", topic_name),
                Err(e) => warn!("Failed to subscribe to topic {}: {}", topic_name, e),
            }
        }
        topics
    }

    /// Subscribe to a named gossipsub topic (used for per-chain topics in Phase 5).
    pub fn subscribe_topic(&mut self, topic_name: &str) -> bool {
        let topic = gossipsub::IdentTopic::new(topic_name);
        match self.gossipsub.subscribe(&topic) {
            Ok(true) => {
                debug!("Subscribed to topic: {}", topic_name);
                true
            }
            Ok(false) => {
                warn!("Already subscribed to topic: {}", topic_name);
                false
            }
            Err(e) => {
                warn!("Failed to subscribe to topic {}: {}", topic_name, e);
                false
            }
        }
    }

    /// Publish a message to a gossipsub topic.
    pub fn publish(&mut self, topic: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let topic = gossipsub::IdentTopic::new(topic);
        self.gossipsub
            .publish(topic, data)
            .map_err(|e| anyhow::anyhow!("Failed to publish: {}", e))?;
        Ok(())
    }

    /// Send a direct request to a peer.
    pub fn send_request(
        &mut self,
        peer: &PeerId,
        request: DirectRequestMessage,
    ) -> libp2p::request_response::OutboundRequestId {
        self.request_response.send_request(peer, request)
    }

    /// Send a direct response to a peer.
    pub fn send_response(
        &mut self,
        channel: ResponseChannel<DirectResponseMessage>,
        response: DirectResponseMessage,
    ) -> anyhow::Result<()> {
        self.request_response
            .send_response(channel, response)
            .map_err(|e| anyhow::anyhow!("Failed to send response: {:?}", e))?;
        Ok(())
    }
}
