#![forbid(unsafe_code)]
//! `libp2p` networking swarm, compact blocks, header-first sync, and peer scoring for Nexari v2 (NIP-005).

pub mod protocol;
pub mod scoring;
pub mod swarm;

use nexari_primitives::Network;
use serde::{Deserialize, Serialize};

pub use libp2p::PeerId;
pub use libp2p::request_response::ResponseChannel;
pub use protocol::{
    CompactBlock, MAX_BLOCKS_PER_MSG, MAX_HEADERS_PER_MSG, NexariSyncCodec, ShortTxId, SyncRequest,
    SyncResponse, compute_short_txid,
};
pub use scoring::{BAN_THRESHOLD, PeerScorer};
pub use swarm::{P2pCommand, P2pError, P2pEvent, P2pHandle, P2pNode};

/// Stream protocol identifier for header-first chain synchronization.
pub const PROTOCOL_SYNC: &str = "/nexari/sync/1.0.0";

/// `PubSub` topic/protocol identifier for compact block propagation.
pub const PROTOCOL_BLOCKS: &str = "/nexari/blocks/1.0.0";

/// `PubSub` topic/protocol identifier for transaction relay.
pub const PROTOCOL_TXS: &str = "/nexari/txs/1.0.0";

/// Hard upper bound on any single P2P message frame (`4 MiB`).
pub const MAX_P2P_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for the P2P networking swarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pConfig {
    /// Target network preset.
    pub network: Network,
    /// Multiaddress to bind (`"/ip4/0.0.0.0/tcp/<port>"` when empty).
    #[serde(default)]
    pub listen_addr: String,
    /// TCP listening port used when `listen_addr` is empty.
    pub listen_port: u16,
    /// Bootstrap peer multiaddresses.
    pub bootstrap_peers: Vec<String>,
    /// Target number of outbound connections.
    pub target_outbound_peers: usize,
}

impl P2pConfig {
    /// Builds a [`P2pConfig`] pre-filled with canonical network defaults.
    #[must_use]
    pub fn for_network(network: Network) -> Self {
        let params = network.params();
        Self {
            network,
            listen_addr: format!("/ip4/0.0.0.0/tcp/{}", params.default_p2p_port),
            listen_port: params.default_p2p_port,
            bootstrap_peers: Vec::new(),
            target_outbound_peers: 8,
        }
    }
}
