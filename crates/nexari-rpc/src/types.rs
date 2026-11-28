//! JSON-RPC 2.0 request/response envelopes, DTO payloads, and `WebSocket` event schemas.

use nexari_primitives::{BlockHeader, Network, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Incoming JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcRequest {
    /// Protocol version (`"2.0"`).
    pub jsonrpc: String,
    /// Target RPC method name.
    pub method: String,
    /// Optional positional array or named object parameters.
    #[serde(default)]
    pub params: Value,
    /// Caller-supplied correlation identifier.
    #[serde(default)]
    pub id: Value,
}

/// JSON-RPC 2.0 structured error payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Standard or application-defined JSON-RPC error code.
    pub code: i32,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Result payload when successful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload when unsuccessful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
    /// Correlation identifier echoed from [`JsonRpcRequest`].
    pub id: Value,
}

impl JsonRpcResponse {
    /// Constructs a success response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            result: Some(result),
            error: None,
            id,
        }
    }

    /// Constructs an error response.
    #[must_use]
    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
            id,
        }
    }
}

/// Response returned by `nexari_getChainInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcChainInfo {
    /// Active network preset.
    pub network: Network,
    /// Canonical tip height (`0` at genesis).
    pub height: u64,
    /// Hex-encoded canonical tip block hash.
    pub best_block_hash: String,
    /// Current `NexPoC` base target.
    pub base_target: u64,
    /// Cumulative chain work as a decimal string.
    pub cumulative_work: String,
    /// Current mempool transaction count.
    pub mempool_txs: usize,
    /// Current mempool serialized byte footprint.
    pub mempool_bytes: usize,
    /// Active UTXO set size.
    pub utxo_count: u64,
    /// Connected P2P peer count.
    pub peer_count: usize,
}

/// Response returned by `nexari_getBlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcBlockResponse {
    /// Hex-encoded block header hash.
    pub hash: String,
    /// Block height.
    pub height: u64,
    /// Full consensus block header.
    pub header: BlockHeader,
    /// Hex-encoded canonical transactions.
    pub transactions_hex: Vec<String>,
}

/// Response returned by `nexari_getTransaction`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcTxResponse {
    /// Hex-encoded `TxId`.
    pub txid: String,
    /// Whether the transaction is currently unconfirmed in the mempool.
    pub in_mempool: bool,
    /// Block height if confirmed (`None` while in mempool).
    pub block_height: Option<u64>,
    /// Decoded transaction structure.
    pub tx: Transaction,
}

/// Single UTXO entry returned by `nexari_getUtxosByScript`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcUtxoItem {
    /// Hex-encoded creating `TxId`.
    pub txid: String,
    /// Output index.
    pub vout: u32,
    /// Native balance in `nexa`.
    pub value_nexa: u64,
    /// Hex-encoded 32-byte script commitment.
    pub script_commitment: String,
    /// Height at which this UTXO was created.
    pub height: u64,
    /// Whether this UTXO originates from a coinbase transaction.
    pub is_coinbase: bool,
}

/// Response returned by `nexari_getMiningInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcMiningInfo {
    /// Active network preset.
    pub network: Network,
    /// Next block height (`tip.height + 1`).
    pub height: u64,
    /// Hex-encoded parent block hash.
    pub prev_block_hash: String,
    /// UNIX timestamp of the parent block.
    pub prev_block_timestamp: u64,
    /// Hex-encoded 32-byte `NexPoC` generation signature.
    pub generation_signature: String,
    /// Active scoop index in `[0, 4096)`.
    pub scoop_index: u16,
    /// Required base target for `height`.
    pub base_target: u64,
    /// Required Wesolowski VDF iterations for `height`.
    pub vdf_iterations: u64,
    /// Network target block interval in seconds.
    pub target_block_time_secs: u64,
    /// Block subsidy at `height` in `nexa`.
    pub coinbase_subsidy_nexa: u64,
    /// Whether a verified VDF proof is already cached for `(height, generation_signature)`.
    pub has_vdf_proof: bool,
}

/// VDF proof submission payload for `nexari_submitVdfProof` and `nexari_getVdfProof`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcVdfSubmission {
    /// Block height this VDF proof belongs to.
    pub height: u64,
    /// Hex-encoded `generation_signature` challenge.
    pub generation_signature: String,
    /// Hex-encoded Wesolowski VDF output bytes.
    pub output_hex: String,
    /// Hex-encoded Wesolowski VDF proof bytes.
    pub proof_hex: String,
    /// Proven sequential squaring iteration count.
    pub iterations: u64,
}

/// Response returned by `nexari_getVdfProof`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcVdfStatus {
    /// Whether a verified VDF proof is available for the active challenge.
    pub ready: bool,
    /// Cached proof payload when `ready` is `true`.
    pub submission: Option<RpcVdfSubmission>,
}

/// Response returned by `nexari_getBlockTemplate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcBlockTemplate {
    /// Mining challenge and difficulty metadata.
    pub mining_info: RpcMiningInfo,
    /// Verified VDF proof for the current challenge, if ready.
    pub vdf: Option<RpcVdfSubmission>,
    /// Selected non-coinbase mempool transactions (canonical hex).
    pub transactions_hex: Vec<String>,
    /// Sum of fees paid by `transactions_hex` in `nexa`.
    pub total_fees_nexa: u64,
}

/// Real-time node notification broadcast over `/ws`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeEvent {
    /// Canonical chain tip advanced or reorganized.
    NewBlock {
        /// New tip height.
        height: u64,
        /// Hex-encoded new tip hash.
        hash: String,
    },
    /// Validated transaction admitted into the mempool.
    NewTransaction {
        /// Hex-encoded `TxId`.
        txid: String,
    },
    /// Timelord VDF proof verified and cached for the next block.
    VdfReady {
        /// Target block height.
        height: u64,
        /// Hex-encoded challenge `generation_signature`.
        generation_signature: String,
    },
}
