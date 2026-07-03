/// Gossipsub message handling – serialize/deserialize and route gossip messages.
///
/// All messages published on gossipsub topics are serialized via bincode
/// for efficiency. Cap'n Proto encoding is used for the payload where applicable.
use crate::behavior::{DezonBehaviour, DirectRequestMessage, DirectResponseMessage};
use anyhow::Result;
use dezon_core::types::{Block, CommitteeInfo, RAGProposal};
use libp2p::gossipsub::TopicHash;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Gossip message types that can be published on the network.
#[derive(Clone, Serialize, Deserialize)]
pub enum GossipPayload {
    /// A new block has been produced.
    Block(Vec<u8>),
    /// A new RAG proposal has been submitted.
    Proposal(Vec<u8>),
    /// Committee-related message.
    Committee(Vec<u8>),
}

/// Handle an incoming gossipsub message.
pub fn handle_gossip_message(topic: &TopicHash, data: &[u8]) -> Result<Option<GossipPayload>> {
    match topic.as_str() {
        t if t.contains("dezon-blocks") => {
            debug!("Received block gossip message");
            Ok(Some(GossipPayload::Block(data.to_vec())))
        }
        t if t.contains("dezon-proposals") => {
            debug!("Received proposal gossip message");
            Ok(Some(GossipPayload::Proposal(data.to_vec())))
        }
        t if t.contains("dezon-committee") => {
            debug!("Received committee gossip message");
            Ok(Some(GossipPayload::Committee(data.to_vec())))
        }
        _ => {
            warn!("Unknown gossip topic: {}", topic);
            Ok(None)
        }
    }
}

/// Serialize and publish a block on the gossipsub network.
pub fn publish_block(behaviour: &mut DezonBehaviour, block: &Block) -> Result<()> {
    let data = bincode::serialize(block)?;
    behaviour.publish(crate::behavior::BLOCK_TOPIC, data)?;
    Ok(())
}

/// Serialize and publish a proposal on the gossipsub network.
pub fn publish_proposal(behaviour: &mut DezonBehaviour, proposal: &RAGProposal) -> Result<()> {
    let data = proposal.to_bincode()?;
    behaviour.publish(crate::behavior::PROPOSAL_TOPIC, data)?;
    Ok(())
}

/// Serialize and publish committee info on the gossipsub network.
pub fn publish_committee(behaviour: &mut DezonBehaviour, committee: &CommitteeInfo) -> Result<()> {
    let data = committee.to_bytes();
    behaviour.publish(crate::behavior::COMMITTEE_TOPIC, data)?;
    Ok(())
}

/// Deserialize a block from gossip bytes.
pub fn deserialize_block(data: &[u8]) -> Result<Block> {
    Ok(bincode::deserialize(data)?)
}

/// Deserialize a proposal from gossip bytes.
pub fn deserialize_proposal(data: &[u8]) -> Result<RAGProposal> {
    Ok(bincode::deserialize(data)?)
}

/// Deserialize committee info from gossip bytes.
pub fn deserialize_committee(data: &[u8]) -> Result<CommitteeInfo> {
    CommitteeInfo::from_bytes(data)
}

/// Create a direct request message.
pub fn make_request(request_type: &str, data: Vec<u8>) -> DirectRequestMessage {
    DirectRequestMessage {
        request_type: request_type.to_string(),
        data,
    }
}

/// Create a successful direct response.
pub fn make_response(data: Vec<u8>) -> DirectResponseMessage {
    DirectResponseMessage {
        success: true,
        data,
        error: None,
    }
}

/// Create an error direct response.
pub fn make_error_response(error: &str) -> DirectResponseMessage {
    DirectResponseMessage {
        success: false,
        data: Vec::new(),
        error: Some(error.to_string()),
    }
}
