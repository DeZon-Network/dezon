//! # dezon-p2p
//!
//! P2P networking layer for Dezon, built on `libp2p`:
//! - [`behavior`] – composite `NetworkBehaviour` (gossipsub + request-response + mDNS + identify + ping).
//! - [`gossip`] – gossip message payloads and (de)serialization helpers.
//! - [`network_event`] – unified `NetworkEvent` enum + swarm event processor.
//! - [`wire`] – Cap'n Proto wire format conversion (core types ↔ generated schemas).
//!
//! Wire serialization: gossip payloads currently use bincode; Cap'n Proto wire
//! encoding is available via the [`wire`] module for structured message types.

// Cap'n Proto generated modules.
// Each generated file declares `pub mod <struct_name> { ... }` at the crate-root level.
// Wrapping each file in a named module (e.g. `types_capnp`) so that cross-references
// like `crate::types_capnp::hash` resolve correctly.
pub mod types_capnp {
    include!(concat!(env!("OUT_DIR"), "/types_capnp.rs"));
}
pub mod blocks_capnp {
    include!(concat!(env!("OUT_DIR"), "/blocks_capnp.rs"));
}
pub mod proposals_capnp {
    include!(concat!(env!("OUT_DIR"), "/proposals_capnp.rs"));
}
pub mod consensus_capnp {
    include!(concat!(env!("OUT_DIR"), "/consensus_capnp.rs"));
}
pub mod network_capnp {
    include!(concat!(env!("OUT_DIR"), "/network_capnp.rs"));
}

pub mod behavior;
pub mod gossip;
pub mod network_event;
pub mod wire;

pub use behavior::{DezonBehaviour, DirectRequestMessage, DirectResponseMessage};
pub use gossip::GossipPayload;
pub use network_event::{process_swarm_event, NetworkEvent};
