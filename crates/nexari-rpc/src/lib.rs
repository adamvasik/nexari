#![forbid(unsafe_code)]
//! JSON-RPC 2.0 server, `WebSocket` events, and `Prometheus` metrics for Nexari v2 (NIP-005).

pub mod server;
pub mod types;

use nexari_primitives::Network;
use serde::{Deserialize, Serialize};

pub use server::{
    NodeBroadcast, NodeRpcState, RpcError, RpcMetrics, RpcServerHandle, SharedNodeContext,
    build_router, start_rpc_server,
};
pub use types::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, NodeEvent, RpcBlockResponse, RpcBlockTemplate,
    RpcChainInfo, RpcMiningInfo, RpcTxResponse, RpcUtxoItem, RpcVdfStatus, RpcVdfSubmission,
};

/// JSON-RPC method: return chain height, tip, base target, and sync status.
pub const METHOD_GET_CHAIN_INFO: &str = "nexari_getChainInfo";
/// JSON-RPC method: retrieve a block by height or hash.
pub const METHOD_GET_BLOCK: &str = "nexari_getBlock";
/// JSON-RPC method: retrieve a confirmed or mempool transaction.
pub const METHOD_GET_TRANSACTION: &str = "nexari_getTransaction";
/// JSON-RPC method: submit a canonical hex-encoded transaction.
pub const METHOD_SEND_RAW_TX: &str = "nexari_sendRawTransaction";
/// JSON-RPC method: list unspent outputs for a 32-byte script commitment.
pub const METHOD_GET_UTXOS_BY_SCRIPT: &str = "nexari_getUtxosByScript";
/// JSON-RPC method: fetch current `PoC` challenge, scoop index, and base target.
pub const METHOD_GET_MINING_INFO: &str = "nexari_getMiningInfo";
/// JSON-RPC method: fetch cached verified timelord VDF proof for the pending block height.
pub const METHOD_GET_VDF_PROOF: &str = "nexari_getVdfProof";
/// JSON-RPC method: submit a Wesolowski VDF proof from a timelord.
pub const METHOD_SUBMIT_VDF_PROOF: &str = "nexari_submitVdfProof";
/// JSON-RPC method: build a candidate block template with selected mempool transactions.
pub const METHOD_GET_BLOCK_TEMPLATE: &str = "nexari_getBlockTemplate";
/// JSON-RPC method: submit a complete signed block solution.
pub const METHOD_SUBMIT_BLOCK: &str = "nexari_submitBlock";
/// JSON-RPC method: submit a winning `PoC` proof / block solution.
pub const METHOD_SUBMIT_NONCE: &str = "nexari_submitNonce";

/// Configuration for the node JSON-RPC and `Prometheus` metrics server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcConfig {
    /// Socket bind address (e.g. `127.0.0.1:19332`).
    pub bind_addr: String,
    /// Enable `Prometheus` `/metrics` endpoint.
    pub enable_metrics: bool,
}

impl RpcConfig {
    /// Builds an [`RpcConfig`] pre-filled with canonical network defaults.
    #[must_use]
    pub fn for_network(network: Network) -> Self {
        let params = network.params();
        Self {
            bind_addr: format!("127.0.0.1:{}", params.default_rpc_port),
            enable_metrics: true,
        }
    }
}
