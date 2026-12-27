//! Real multi-node P2P gossip and stateless sync layer for Mote (`v0.2.0-testnet`).
//!
//! Defines the canonical GossipSub topics and `/mote/sync/v1` request-response protocol behind a
//! modular [`TransportBackend`] trait. Because `crates.io` is unavailable in offline builds, the
//! default [`P2pNode`] runs a self-contained pure-Rust TCP framed transport (with optional UDP
//! peer-discovery beacons) and post-quantum BLAKE3-authenticated session MACs, ready to swap in
//! `libp2p` (QUIC + Noise + Yamux + GossipSub + Kademlia/mDNS) without altering upper layers.

pub mod messages;
pub mod multiaddr;
pub mod transport;

pub use messages::{
    BlockMessage, GossipFrame, GossipTopic, IntentMessage, NetworkError, SyncRequest,
    SyncResponse, TransportBackend, VoteMessage,
};
pub use multiaddr::{Multiaddr, TransportProto};
pub use transport::{NetworkEvent, P2pConfig, P2pNode, SyncProvider};

/// Canonical GossipSub topic for Proof-Carrying State Transitions & causal intents.
pub const TOPIC_INTENTS: &str = "/mote/intents/v1";
/// Canonical GossipSub topic for folded `BlockProof` envelopes & 32-byte `StateRoot` updates.
pub const TOPIC_BLOCKS: &str = "/mote/blocks/v1";
/// Canonical GossipSub topic for PQ votes, quorum certs, and slashing/omission evidence.
pub const TOPIC_VOTES: &str = "/mote/votes/v1";
/// Canonical request-response protocol for stateless genesis-to-tip sync.
pub const SYNC_PROTOCOL: &str = "/mote/sync/v1";
