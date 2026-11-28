//! `axum` HTTP JSON-RPC 2.0 router, `/ws` `WebSocket` event stream, and `/metrics` exposition.

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use nexari_consensus::{
    BlockAcceptStatus, ChainManager, StoreUtxoView, block_subsidy, validate_transaction,
};
use nexari_crypto::{ClassGroupVdf, VdfVerifier};
use nexari_mempool::TxMempool;
use nexari_poc::{derive_generation_signature, next_base_target, scoop_index};
use nexari_primitives::{Block, Decode, Encode, Hash256, Transaction};
use nexari_script::MAX_BLOCK_CU;
use nexari_storage::ChainStore;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::types::{
    JsonRpcRequest, JsonRpcResponse, NodeEvent, RpcBlockResponse, RpcBlockTemplate, RpcChainInfo,
    RpcMiningInfo, RpcTxResponse, RpcUtxoItem, RpcVdfStatus, RpcVdfSubmission,
};
use crate::{
    METHOD_GET_BLOCK, METHOD_GET_BLOCK_TEMPLATE, METHOD_GET_CHAIN_INFO, METHOD_GET_MINING_INFO,
    METHOD_GET_TRANSACTION, METHOD_GET_UTXOS_BY_SCRIPT, METHOD_GET_VDF_PROOF, METHOD_SEND_RAW_TX,
    METHOD_SUBMIT_BLOCK, METHOD_SUBMIT_NONCE, METHOD_SUBMIT_VDF_PROOF, RpcConfig,
};

const MAX_BLOCK_TX_SELECTION_BYTES: usize = 2_000_000;
const RECENT_TX_SCAN_DEPTH: u64 = 256;

/// Errors emitted while starting the HTTP/JSON-RPC server.
#[derive(Debug, Error)]
pub enum RpcError {
    /// Failed to bind TCP listener on configured address.
    #[error("failed to bind RPC server on '{0}': {1}")]
    BindFailed(String, std::io::Error),
}

/// Outbound network relay message emitted when RPC admits a local block or transaction.
#[derive(Debug, Clone)]
pub enum NodeBroadcast {
    /// Broadcast a newly accepted block via P2P compact block relay.
    Block(Box<Block>),
    /// Broadcast a newly admitted transaction via P2P mempool relay.
    Transaction(Transaction),
}

/// Prometheus counter snapshot for node RPC and consensus activity.
#[derive(Debug, Default)]
pub struct RpcMetrics {
    /// Total JSON-RPC requests served.
    pub rpc_requests_total: AtomicU64,
    /// Total blocks submitted via RPC.
    pub blocks_submitted_total: AtomicU64,
    /// Total transactions submitted via RPC.
    pub txs_submitted_total: AtomicU64,
    /// Total VDF proofs accepted via RPC.
    pub vdf_proofs_submitted_total: AtomicU64,
}

/// Mutable consensus and mempool state shared by RPC, WebSocket, P2P, and metrics handlers.
#[derive(Debug)]
pub struct SharedNodeContext<S: ChainStore> {
    /// Active consensus chain manager.
    pub chain: ChainManager<S>,
    /// Active transaction mempool.
    pub mempool: TxMempool,
    /// Most recent verified timelord VDF proof for the pending block height.
    pub latest_vdf: Option<RpcVdfSubmission>,
    /// Connected P2P peer count (updated by `nexarid`).
    pub peer_count: usize,
    /// Optional path to persist `mempool.dat` on updates.
    pub mempool_path: Option<PathBuf>,
}

/// Cloneable server state injected into `axum` route handlers.
#[derive(Debug)]
pub struct NodeRpcState<S: ChainStore> {
    /// Shared consensus, mempool, and VDF cache lock.
    pub context: Arc<RwLock<SharedNodeContext<S>>>,
    /// Event broadcast channel for `/ws` subscribers.
    pub events_tx: broadcast::Sender<NodeEvent>,
    /// Optional channel forwarding locally accepted blocks/txs to the P2P swarm.
    pub p2p_broadcast_tx: Option<mpsc::UnboundedSender<NodeBroadcast>>,
    /// Atomic `Prometheus` counters.
    pub metrics: Arc<RpcMetrics>,
    /// Whether `/metrics` is enabled.
    pub enable_metrics: bool,
}

impl<S: ChainStore> Clone for NodeRpcState<S> {
    fn clone(&self) -> Self {
        Self {
            context: Arc::clone(&self.context),
            events_tx: self.events_tx.clone(),
            p2p_broadcast_tx: self.p2p_broadcast_tx.clone(),
            metrics: Arc::clone(&self.metrics),
            enable_metrics: self.enable_metrics,
        }
    }
}

/// Running JSON-RPC HTTP server handle.
#[derive(Debug)]
pub struct RpcServerHandle {
    /// Local bound socket address.
    pub local_addr: std::net::SocketAddr,
    /// Background `axum::serve` task handle.
    pub task: JoinHandle<()>,
}

/// Builds the `axum::Router` exposing `/`, `/ws`, `/metrics`, and `/health`.
pub fn build_router<S>(state: NodeRpcState<S>) -> Router
where
    S: ChainStore + Send + Sync + 'static,
{
    Router::new()
        .route("/", post(handle_rpc::<S>))
        .route("/ws", get(handle_ws::<S>))
        .route("/metrics", get(handle_metrics::<S>))
        .route("/health", get(handle_health))
        .with_state(state)
}

/// Binds [`RpcConfig::bind_addr`] and spawns the `axum` server on Tokio.
pub async fn start_rpc_server<S>(
    config: &RpcConfig,
    state: NodeRpcState<S>,
) -> Result<RpcServerHandle, RpcError>
where
    S: ChainStore + Send + Sync + 'static,
{
    let listener = TcpListener::bind(&config.bind_addr)
        .await
        .map_err(|e| RpcError::BindFailed(config.bind_addr.clone(), e))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| RpcError::BindFailed(config.bind_addr.clone(), e))?;
    let router = build_router(state);
    let task = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            tracing::error!(%err, "axum RPC server exited with error");
        }
    });
    info!(%local_addr, "JSON-RPC server listening");
    Ok(RpcServerHandle { local_addr, task })
}

async fn handle_health() -> &'static str {
    "ok\n"
}

async fn handle_ws<S: ChainStore + Send + Sync + 'static>(
    ws: WebSocketUpgrade,
    State(state): State<NodeRpcState<S>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| drive_ws(socket, state.events_tx.subscribe()))
}

async fn drive_ws(mut socket: WebSocket, mut rx: broadcast::Receiver<NodeEvent>) {
    while let Ok(event) = rx.recv().await {
        let Ok(json_text) = serde_json::to_string(&event) else {
            continue;
        };
        if socket.send(Message::Text(json_text.into())).await.is_err() {
            break;
        }
    }
}

async fn handle_metrics<S: ChainStore + Send + Sync + 'static>(
    State(state): State<NodeRpcState<S>>,
) -> impl IntoResponse {
    if !state.enable_metrics {
        return (
            StatusCode::NOT_FOUND,
            [("content-type", "text/plain; charset=utf-8")],
            "metrics disabled\n".to_owned(),
        );
    }

    let (height, mempool_txs, mempool_bytes, utxo_count, peer_count) = {
        let guard = state.context.read().await;
        let height = guard
            .chain
            .store()
            .tip()
            .ok()
            .flatten()
            .map_or(0, |(h, _)| h);
        let utxo_count = guard.chain.store().utxo_count().unwrap_or(0);
        (
            height,
            guard.mempool.len(),
            guard.mempool.total_bytes(),
            utxo_count,
            guard.peer_count,
        )
    };

    let body = format!(
        "# HELP nexari_chain_height Current canonical block height\n\
         # TYPE nexari_chain_height gauge\n\
         nexari_chain_height {height}\n\
         # HELP nexari_mempool_txs Pending transactions in mempool\n\
         # TYPE nexari_mempool_txs gauge\n\
         nexari_mempool_txs {mempool_txs}\n\
         # HELP nexari_mempool_bytes Serialized bytes in mempool\n\
         # TYPE nexari_mempool_bytes gauge\n\
         nexari_mempool_bytes {mempool_bytes}\n\
         # HELP nexari_utxo_count Current unspent transaction outputs\n\
         # TYPE nexari_utxo_count gauge\n\
         nexari_utxo_count {utxo_count}\n\
         # HELP nexari_peer_count Connected P2P peers\n\
         # TYPE nexari_peer_count gauge\n\
         nexari_peer_count {peer_count}\n\
         # HELP nexari_rpc_requests_total Total JSON-RPC requests handled\n\
         # TYPE nexari_rpc_requests_total counter\n\
         nexari_rpc_requests_total {}\n\
         # HELP nexari_blocks_submitted_total Total blocks submitted via JSON-RPC\n\
         # TYPE nexari_blocks_submitted_total counter\n\
         nexari_blocks_submitted_total {}\n\
         # HELP nexari_txs_submitted_total Total transactions submitted via JSON-RPC\n\
         # TYPE nexari_txs_submitted_total counter\n\
         nexari_txs_submitted_total {}\n\
         # HELP nexari_vdf_proofs_submitted_total Total VDF proofs accepted via JSON-RPC\n\
         # TYPE nexari_vdf_proofs_submitted_total counter\n\
         nexari_vdf_proofs_submitted_total {}\n",
        state.metrics.rpc_requests_total.load(Ordering::Relaxed),
        state.metrics.blocks_submitted_total.load(Ordering::Relaxed),
        state.metrics.txs_submitted_total.load(Ordering::Relaxed),
        state
            .metrics
            .vdf_proofs_submitted_total
            .load(Ordering::Relaxed),
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

async fn handle_rpc<S: ChainStore + Send + Sync + 'static>(
    State(state): State<NodeRpcState<S>>,
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    state
        .metrics
        .rpc_requests_total
        .fetch_add(1, Ordering::Relaxed);

    if req.jsonrpc != "2.0" {
        return Json(JsonRpcResponse::err(
            req.id,
            -32600,
            "invalid jsonrpc version (expected \"2.0\")",
        ));
    }

    let id = req.id.clone();
    let res = match req.method.as_str() {
        METHOD_GET_CHAIN_INFO => rpc_get_chain_info(&state).await,
        METHOD_GET_BLOCK => rpc_get_block(&state, &req.params).await,
        METHOD_GET_TRANSACTION => rpc_get_transaction(&state, &req.params).await,
        METHOD_SEND_RAW_TX => rpc_send_raw_tx(&state, &req.params).await,
        METHOD_GET_UTXOS_BY_SCRIPT => rpc_get_utxos_by_script(&state, &req.params).await,
        METHOD_GET_MINING_INFO => rpc_get_mining_info(&state).await,
        METHOD_GET_VDF_PROOF => rpc_get_vdf_proof(&state).await,
        METHOD_SUBMIT_VDF_PROOF => rpc_submit_vdf_proof(&state, &req.params).await,
        METHOD_GET_BLOCK_TEMPLATE => rpc_get_block_template(&state).await,
        METHOD_SUBMIT_BLOCK => rpc_submit_block(&state, &req.params).await,
        METHOD_SUBMIT_NONCE => Err((
            -32601,
            "use nexari_submitBlock to submit signed blocks".to_owned(),
        )),
        other => Err((-32601, format!("method not found: {other}"))),
    };

    match res {
        Ok(value) => Json(JsonRpcResponse::ok(id, value)),
        Err((code, msg)) => Json(JsonRpcResponse::err(id, code, msg)),
    }
}

type RpcCallResult = Result<Value, (i32, String)>;

#[allow(clippy::needless_pass_by_value)]
fn internal_err(msg: impl ToString) -> (i32, String) {
    (-32603, msg.to_string())
}

fn invalid_params(msg: impl Into<String>) -> (i32, String) {
    (-32602, msg.into())
}

fn extract_string_param(params: &Value, key: &str) -> Result<String, (i32, String)> {
    if let Some(s) = params.get(key).and_then(Value::as_str) {
        return Ok(s.to_owned());
    }
    if let Some(s) = params
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
    {
        return Ok(s.to_owned());
    }
    Err(invalid_params(format!("missing string parameter '{key}'")))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn compute_mining_info<S: ChainStore>(
    ctx: &SharedNodeContext<S>,
) -> Result<RpcMiningInfo, (i32, String)> {
    let store = ctx.chain.store();
    let (tip_height, tip_hash) = store
        .tip()
        .map_err(internal_err)?
        .ok_or_else(|| internal_err("chain store is not initialized with genesis"))?;
    let tip_idx = store
        .get_block_index(&tip_hash)
        .map_err(internal_err)?
        .ok_or_else(|| internal_err("missing tip block index"))?;

    let next_height = tip_height + 1;
    let params = &ctx.chain.config().params;
    let base_target = if next_height == 1 {
        tip_idx.header.base_target
    } else {
        let gp = store
            .get_block_index(&tip_idx.header.prev_block_hash)
            .map_err(internal_err)?
            .ok_or_else(|| internal_err("missing parent index entry"))?;
        let elapsed = tip_idx.header.timestamp.saturating_sub(gp.header.timestamp);
        next_base_target(
            tip_idx.header.base_target,
            elapsed,
            params.target_block_time_secs,
        )
    };

    let generation_signature = derive_generation_signature(&tip_idx.header.vdf.output, next_height);
    let gen_sig_hex = hex::encode(generation_signature.0);
    let has_vdf_proof = ctx.latest_vdf.as_ref().is_some_and(|v| {
        v.height == next_height && v.generation_signature.eq_ignore_ascii_case(&gen_sig_hex)
    });

    Ok(RpcMiningInfo {
        network: params.network,
        height: next_height,
        prev_block_hash: hex::encode(tip_hash.0),
        prev_block_timestamp: tip_idx.header.timestamp,
        generation_signature: gen_sig_hex,
        scoop_index: scoop_index(&generation_signature),
        base_target,
        vdf_iterations: params.vdf_iterations_per_block,
        target_block_time_secs: params.target_block_time_secs,
        coinbase_subsidy_nexa: block_subsidy(next_height, params).as_nexa(),
        has_vdf_proof,
    })
}

async fn rpc_get_chain_info<S: ChainStore>(state: &NodeRpcState<S>) -> RpcCallResult {
    let guard = state.context.read().await;
    let store = guard.chain.store();
    let (height, tip_hash) = store
        .tip()
        .map_err(internal_err)?
        .ok_or_else(|| internal_err("chain store not initialized"))?;
    let tip_idx = store
        .get_block_index(&tip_hash)
        .map_err(internal_err)?
        .ok_or_else(|| internal_err("missing tip block index"))?;
    let utxo_count = store.utxo_count().map_err(internal_err)?;

    let info = RpcChainInfo {
        network: guard.chain.config().params.network,
        height,
        best_block_hash: hex::encode(tip_hash.0),
        base_target: tip_idx.header.base_target,
        cumulative_work: tip_idx.cumulative_work.to_string(),
        mempool_txs: guard.mempool.len(),
        mempool_bytes: guard.mempool.total_bytes(),
        utxo_count,
        peer_count: guard.peer_count,
    };
    serde_json::to_value(info).map_err(internal_err)
}

async fn rpc_get_block<S: ChainStore>(state: &NodeRpcState<S>, params: &Value) -> RpcCallResult {
    let guard = state.context.read().await;
    let store = guard.chain.store();

    let hash = if let Some(hash_hex) = params.get("hash").and_then(Value::as_str) {
        hash_hex
            .parse::<Hash256>()
            .map_err(|e| invalid_params(format!("invalid block hash: {e}")))?
    } else if let Some(height) = params.get("height").and_then(Value::as_u64) {
        store
            .get_block_hash_by_height(height)
            .map_err(internal_err)?
            .ok_or_else(|| (-32004, format!("no block at height {height}")))?
    } else if let Some(arr) = params.as_array() {
        let first = arr
            .first()
            .ok_or_else(|| invalid_params("expected block hash or height"))?;
        if let Some(h) = first.as_u64() {
            store
                .get_block_hash_by_height(h)
                .map_err(internal_err)?
                .ok_or_else(|| (-32004, format!("no block at height {h}")))?
        } else if let Some(s) = first.as_str() {
            s.parse::<Hash256>()
                .map_err(|e| invalid_params(format!("invalid block hash: {e}")))?
        } else {
            return Err(invalid_params(
                "expected block hash string or height integer",
            ));
        }
    } else {
        return Err(invalid_params("expected 'hash' or 'height' parameter"));
    };

    let block = store
        .get_block(&hash)
        .map_err(internal_err)?
        .ok_or_else(|| (-32004, format!("block {hash} not found")))?;
    let resp = RpcBlockResponse {
        hash: hex::encode(hash.0),
        height: block.header.height,
        transactions_hex: block
            .transactions
            .iter()
            .map(|tx| hex::encode(tx.encode_to_vec()))
            .collect(),
        header: block.header,
    };
    serde_json::to_value(resp).map_err(internal_err)
}

async fn rpc_get_transaction<S: ChainStore>(
    state: &NodeRpcState<S>,
    params: &Value,
) -> RpcCallResult {
    let txid_hex = extract_string_param(params, "txid")?;
    let txid = txid_hex
        .parse::<Hash256>()
        .map_err(|e| invalid_params(format!("invalid txid: {e}")))?;

    let guard = state.context.read().await;
    if let Some(entry) = guard.mempool.get(&txid) {
        let resp = RpcTxResponse {
            txid: hex::encode(txid.0),
            in_mempool: true,
            block_height: None,
            tx: entry.tx.clone(),
        };
        return serde_json::to_value(resp).map_err(internal_err);
    }

    let store = guard.chain.store();
    if let Some((tip_height, _)) = store.tip().map_err(internal_err)? {
        let floor = tip_height.saturating_sub(RECENT_TX_SCAN_DEPTH);
        for height in (floor..=tip_height).rev() {
            if let Some(bhash) = store
                .get_block_hash_by_height(height)
                .map_err(internal_err)?
                && let Some(block) = store.get_block(&bhash).map_err(internal_err)?
            {
                for tx in block.transactions {
                    if tx.txid() == txid {
                        let resp = RpcTxResponse {
                            txid: hex::encode(txid.0),
                            in_mempool: false,
                            block_height: Some(height),
                            tx,
                        };
                        return serde_json::to_value(resp).map_err(internal_err);
                    }
                }
            }
        }
    }

    Err((-32004, format!("transaction {txid} not found")))
}

async fn rpc_send_raw_tx<S: ChainStore>(state: &NodeRpcState<S>, params: &Value) -> RpcCallResult {
    let raw_hex = extract_string_param(params, "hex")?;
    let bytes = hex::decode(raw_hex.trim())
        .map_err(|e| invalid_params(format!("invalid hex encoding: {e}")))?;
    let tx = Transaction::decode_exact(&bytes)
        .map_err(|e| invalid_params(format!("invalid canonical transaction bytes: {e}")))?;

    let txid = {
        let mut guard = state.context.write().await;
        let next_height = guard
            .chain
            .store()
            .tip()
            .map_err(internal_err)?
            .map_or(1, |(h, _)| h + 1);
        let ctx_guard = &mut *guard;
        ctx_guard
            .mempool
            .add_transaction(
                tx.clone(),
                ctx_guard.chain.store(),
                next_height,
                now_unix_secs(),
            )
            .map_err(|e| (-32005, format!("mempool rejected transaction: {e}")))?;
        if let Some(path) = &ctx_guard.mempool_path {
            let _ = ctx_guard.mempool.save_to_file(path);
        }
        tx.txid()
    };

    state
        .metrics
        .txs_submitted_total
        .fetch_add(1, Ordering::Relaxed);
    let txid_hex = hex::encode(txid.0);
    let _ = state.events_tx.send(NodeEvent::NewTransaction {
        txid: txid_hex.clone(),
    });
    if let Some(tx_chan) = &state.p2p_broadcast_tx {
        let _ = tx_chan.send(NodeBroadcast::Transaction(tx));
    }

    Ok(json!({ "txid": txid_hex }))
}

async fn rpc_get_utxos_by_script<S: ChainStore>(
    state: &NodeRpcState<S>,
    params: &Value,
) -> RpcCallResult {
    let commit_hex = extract_string_param(params, "script_commitment")?;
    let commit = commit_hex
        .parse::<Hash256>()
        .map_err(|e| invalid_params(format!("invalid script_commitment: {e}")))?;

    let guard = state.context.read().await;
    let items = guard
        .chain
        .store()
        .get_utxos_by_script(&commit)
        .map_err(internal_err)?
        .into_iter()
        .map(|(outpoint, entry)| RpcUtxoItem {
            txid: hex::encode(outpoint.txid.0),
            vout: outpoint.vout,
            value_nexa: entry.output.value.as_nexa(),
            script_commitment: hex::encode(entry.output.script_commitment.0),
            height: entry.height,
            is_coinbase: entry.is_coinbase,
        })
        .collect::<Vec<_>>();

    serde_json::to_value(items).map_err(internal_err)
}

async fn rpc_get_mining_info<S: ChainStore>(state: &NodeRpcState<S>) -> RpcCallResult {
    let guard = state.context.read().await;
    let info = compute_mining_info(&guard)?;
    serde_json::to_value(info).map_err(internal_err)
}

async fn rpc_get_vdf_proof<S: ChainStore>(state: &NodeRpcState<S>) -> RpcCallResult {
    let guard = state.context.read().await;
    let info = compute_mining_info(&guard)?;
    let status = if let Some(sub) = &guard.latest_vdf
        && sub.height == info.height
        && sub
            .generation_signature
            .eq_ignore_ascii_case(&info.generation_signature)
    {
        RpcVdfStatus {
            ready: true,
            submission: Some(sub.clone()),
        }
    } else {
        RpcVdfStatus {
            ready: false,
            submission: None,
        }
    };
    serde_json::to_value(status).map_err(internal_err)
}

async fn rpc_submit_vdf_proof<S: ChainStore>(
    state: &NodeRpcState<S>,
    params: &Value,
) -> RpcCallResult {
    let submission: RpcVdfSubmission = if params.is_object() {
        serde_json::from_value(params.clone())
            .map_err(|e| invalid_params(format!("invalid VDF submission object: {e}")))?
    } else if let Some(first) = params.as_array().and_then(|arr| arr.first()) {
        serde_json::from_value(first.clone())
            .map_err(|e| invalid_params(format!("invalid VDF submission parameter: {e}")))?
    } else {
        return Err(invalid_params("expected VDF submission object"));
    };

    let (network, expected_height, expected_gen_sig_hex, expected_iterations) = {
        let guard = state.context.read().await;
        let info = compute_mining_info(&guard)?;
        (
            info.network,
            info.height,
            info.generation_signature,
            info.vdf_iterations,
        )
    };

    if submission.height != expected_height {
        return Err((
            -32005,
            format!(
                "stale or future VDF height: expected {expected_height}, got {}",
                submission.height
            ),
        ));
    }
    if !submission
        .generation_signature
        .eq_ignore_ascii_case(&expected_gen_sig_hex)
    {
        return Err((
            -32005,
            "VDF generation_signature does not match active challenge".to_owned(),
        ));
    }
    if submission.iterations != expected_iterations {
        return Err((
            -32005,
            format!(
                "VDF iterations mismatch: expected {expected_iterations}, got {}",
                submission.iterations
            ),
        ));
    }

    let gen_sig = submission
        .generation_signature
        .parse::<Hash256>()
        .map_err(|e| invalid_params(format!("invalid generation_signature hex: {e}")))?;
    let output = hex::decode(submission.output_hex.trim())
        .map_err(|e| invalid_params(format!("invalid output_hex: {e}")))?;
    let proof = hex::decode(submission.proof_hex.trim())
        .map_err(|e| invalid_params(format!("invalid proof_hex: {e}")))?;

    let vdf = ClassGroupVdf::for_network(network);
    vdf.verify_proof(&gen_sig, &output, &proof, submission.iterations)
        .map_err(|e| (-32005, format!("Wesolowski VDF verification failed: {e}")))?;

    {
        let mut guard = state.context.write().await;
        guard.latest_vdf = Some(submission.clone());
    }
    state
        .metrics
        .vdf_proofs_submitted_total
        .fetch_add(1, Ordering::Relaxed);
    let _ = state.events_tx.send(NodeEvent::VdfReady {
        height: submission.height,
        generation_signature: submission.generation_signature,
    });

    Ok(json!({
        "accepted": true,
        "height": expected_height
    }))
}

async fn rpc_get_block_template<S: ChainStore>(state: &NodeRpcState<S>) -> RpcCallResult {
    let guard = state.context.read().await;
    let mining_info = compute_mining_info(&guard)?;
    let vdf = guard.latest_vdf.as_ref().and_then(|sub| {
        if sub.height == mining_info.height
            && sub
                .generation_signature
                .eq_ignore_ascii_case(&mining_info.generation_signature)
        {
            Some(sub.clone())
        } else {
            None
        }
    });

    let selected = guard
        .mempool
        .select_for_block(MAX_BLOCK_TX_SELECTION_BYTES, MAX_BLOCK_CU);
    let mut transactions_hex = Vec::with_capacity(selected.len());
    let mut total_fees_nexa = 0u64;
    let maturity = guard.chain.config().coinbase_maturity;
    let utxo_view = StoreUtxoView(guard.chain.store());

    for tx in selected {
        if let Ok(validated) = validate_transaction(
            &tx,
            mining_info.height,
            now_unix_secs(),
            maturity,
            &utxo_view,
        ) {
            total_fees_nexa = total_fees_nexa.saturating_add(validated.fee.as_nexa());
            transactions_hex.push(hex::encode(tx.encode_to_vec()));
        } else {
            debug!(txid = %tx.txid(), "skipping conflicting mempool tx in block template");
        }
    }

    let template = RpcBlockTemplate {
        mining_info,
        vdf,
        transactions_hex,
        total_fees_nexa,
    };
    serde_json::to_value(template).map_err(internal_err)
}

async fn rpc_submit_block<S: ChainStore>(state: &NodeRpcState<S>, params: &Value) -> RpcCallResult {
    let raw_hex = extract_string_param(params, "hex")?;
    let bytes = hex::decode(raw_hex.trim())
        .map_err(|e| invalid_params(format!("invalid block hex: {e}")))?;
    let block = Block::decode_exact(&bytes)
        .map_err(|e| invalid_params(format!("invalid canonical block bytes: {e}")))?;

    let block_hash = block.hash();
    let block_height = block.header.height;

    let status = {
        let mut guard = state.context.write().await;
        let status = guard
            .chain
            .process_block(block.clone())
            .map_err(|e| (-32005, format!("block rejected by consensus: {e}")))?;
        match status {
            BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized => {
                guard.mempool.on_block_connected(&block);
                guard.latest_vdf = None;
                if let Some(path) = &guard.mempool_path {
                    let _ = guard.mempool.save_to_file(path);
                }
            }
            BlockAcceptStatus::StoredOnSideChain | BlockAcceptStatus::AlreadyKnown => {}
        }
        status
    };

    state
        .metrics
        .blocks_submitted_total
        .fetch_add(1, Ordering::Relaxed);

    let hash_hex = hex::encode(block_hash.0);
    if matches!(
        status,
        BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized
    ) {
        let _ = state.events_tx.send(NodeEvent::NewBlock {
            height: block_height,
            hash: hash_hex.clone(),
        });
        if let Some(tx_chan) = &state.p2p_broadcast_tx {
            let _ = tx_chan.send(NodeBroadcast::Block(Box::new(block)));
        }
    }

    let status_str = match status {
        BlockAcceptStatus::ConnectedToTip => "connected_to_tip",
        BlockAcceptStatus::StoredOnSideChain => "stored_on_side_chain",
        BlockAcceptStatus::Reorganized => "reorganized",
        BlockAcceptStatus::AlreadyKnown => "already_known",
    };

    Ok(json!({
        "status": status_str,
        "hash": hash_hex,
        "height": block_height
    }))
}
