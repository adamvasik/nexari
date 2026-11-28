#![forbid(unsafe_code)]
//! Lightweight block explorer and `NexPoC` farming profitability calculator web server.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use axum::{Json, Router};
use nexari_consensus::block_subsidy;
use nexari_primitives::{Address, NEXA_PER_NEX, Network};
use nexari_rpc::{
    METHOD_GET_BLOCK, METHOD_GET_CHAIN_INFO, METHOD_GET_MINING_INFO, METHOD_GET_TRANSACTION,
    METHOD_GET_UTXOS_BY_SCRIPT, RpcChainInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

const EXPLORER_HTML: &str = include_str!("../static/index.html");
const SECONDS_PER_DAY: f64 = 86_400.0;

/// Query parameters for `/api/calculator`.
#[derive(Debug, Clone, Deserialize)]
pub struct CalculatorQuery {
    /// Plotted disk capacity in `TiB`.
    #[serde(default = "default_plot_tib")]
    pub plot_tib: f64,
    /// Effective `PoC+` multiplier (`1.0..=3.0`).
    #[serde(default = "default_multiplier")]
    pub commitment_multiplier: f64,
    /// Optional explicit network capacity override in `TiB`.
    pub netspace_tib: Option<f64>,
    /// Block height at which subsidy is evaluated (`0` if omitted).
    #[serde(default)]
    pub height: u64,
    /// Target network preset.
    #[serde(default = "default_network")]
    pub network: Network,
}

const fn default_plot_tib() -> f64 {
    10.0
}

const fn default_multiplier() -> f64 {
    1.0
}

const fn default_network() -> Network {
    Network::Mainnet
}

/// Farming profitability & expected time-to-win telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FarmingEstimate {
    /// Active network preset.
    pub network: Network,
    /// Plotted disk capacity (`TiB`).
    pub plot_tib: f64,
    /// Effective capacity after `PoC+` multiplier (`TiB`).
    pub effective_tib: f64,
    /// Estimated total network capacity (`TiB`).
    pub netspace_tib: f64,
    /// Current block subsidy (`NEX`).
    pub block_reward_nex: f64,
    /// Expected number of won blocks per day.
    pub expected_blocks_per_day: f64,
    /// Expected daily reward in `NEX`.
    pub expected_daily_nex: f64,
    /// Expected monthly (30-day) reward in `NEX`.
    pub expected_monthly_nex: f64,
    /// Expected time between block wins in seconds (`None` if zero share).
    pub expected_time_to_win_secs: Option<f64>,
}

#[derive(Debug, Clone)]
struct ExplorerState {
    node_rpc: String,
    client: reqwest::Client,
}

/// Estimates total network capacity in `TiB` from `base_target` and `target_block_time_secs`.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn estimate_netspace_tib(base_target: u64, target_block_time_secs: u64) -> f64 {
    if base_target == 0 {
        return 0.0;
    }
    let ratio = (u64::MAX as f64) / ((base_target as f64) * (target_block_time_secs.max(1) as f64));
    (ratio / 4_194_304.0).max(0.001)
}

/// Computes deterministic expected farming rewards from capacity, `PoC+` multiplier, and netspace.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn calculate_farming_rewards(
    plot_tib: f64,
    commitment_multiplier: f64,
    netspace_tib: f64,
    height: u64,
    network: Network,
) -> FarmingEstimate {
    let params = network.params();
    let mult = commitment_multiplier.clamp(1.0, 3.0);
    let safe_plot = plot_tib.max(0.0);
    let effective_tib = safe_plot * mult;
    let safe_netspace = netspace_tib.max(effective_tib).max(0.000_001);

    let blocks_per_day = SECONDS_PER_DAY / (params.target_block_time_secs.max(1) as f64);
    let subsidy_nex = (block_subsidy(height, &params).as_nexa() as f64) / (NEXA_PER_NEX as f64);
    let share = effective_tib / safe_netspace;
    let expected_blocks_per_day = blocks_per_day * share;
    let expected_daily_nex = expected_blocks_per_day * subsidy_nex;
    let expected_monthly_nex = expected_daily_nex * 30.0;
    let expected_time_to_win_secs = if expected_blocks_per_day > 0.0 {
        Some(SECONDS_PER_DAY / expected_blocks_per_day)
    } else {
        None
    };

    FarmingEstimate {
        network,
        plot_tib: safe_plot,
        effective_tib,
        netspace_tib: safe_netspace,
        block_reward_nex: subsidy_nex,
        expected_blocks_per_day,
        expected_daily_nex,
        expected_monthly_nex,
        expected_time_to_win_secs,
    }
}

/// Builds the `axum::Router` serving the HTML explorer + `/api/*` endpoints.
pub fn build_explorer_router(node_rpc: String) -> Router {
    let state = Arc::new(ExplorerState {
        node_rpc,
        client: reqwest::Client::new(),
    });
    Router::new()
        .route("/", get(handle_index))
        .route("/health", get(handle_health))
        .route("/api/overview", get(handle_overview))
        .route("/api/block/{id}", get(handle_block))
        .route("/api/tx/{txid}", get(handle_tx))
        .route("/api/address/{addr}", get(handle_address))
        .route("/api/calculator", get(handle_calculator))
        .with_state(state)
}

async fn rpc_proxy(
    state: &ExplorerState,
    method: &str,
    params: Value,
) -> Result<Value, (StatusCode, Json<Value>)> {
    let payload = json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1
    });
    let resp = state
        .client
        .post(&state.node_rpc)
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": format!("upstream node unreachable: {e}") })),
            )
        })?
        .json::<Value>()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": format!("invalid node JSON: {e}") })),
            )
        })?;
    if let Some(err) = resp.get("error") {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": err }))));
    }
    Ok(resp["result"].clone())
}

async fn handle_index() -> Html<&'static str> {
    Html(EXPLORER_HTML)
}

async fn handle_health() -> &'static str {
    "ok\n"
}

async fn handle_overview(State(state): State<Arc<ExplorerState>>) -> impl IntoResponse {
    match rpc_proxy(&state, METHOD_GET_CHAIN_INFO, json!({})).await {
        Ok(val) => (StatusCode::OK, Json(val)),
        Err(err) => err,
    }
}

async fn handle_block(
    State(state): State<Arc<ExplorerState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let params = id.trim().parse::<u64>().map_or_else(
        |_| json!({ "hash": id }),
        |height| json!({ "height": height }),
    );
    match rpc_proxy(&state, METHOD_GET_BLOCK, params).await {
        Ok(val) => (StatusCode::OK, Json(val)),
        Err(err) => err,
    }
}

async fn handle_tx(
    State(state): State<Arc<ExplorerState>>,
    Path(txid): Path<String>,
) -> impl IntoResponse {
    match rpc_proxy(&state, METHOD_GET_TRANSACTION, json!({ "txid": txid })).await {
        Ok(val) => (StatusCode::OK, Json(val)),
        Err(err) => err,
    }
}

async fn handle_address(
    State(state): State<Arc<ExplorerState>>,
    Path(addr_str): Path<String>,
) -> impl IntoResponse {
    let Ok(addr) = Address::decode(&addr_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid Bech32m address" })),
        );
    };
    let commit_hex = hex::encode(addr.commitment.0);
    match rpc_proxy(
        &state,
        METHOD_GET_UTXOS_BY_SCRIPT,
        json!({ "script_commitment": commit_hex }),
    )
    .await
    {
        Ok(val) => (StatusCode::OK, Json(val)),
        Err(err) => err,
    }
}

async fn handle_calculator(
    State(state): State<Arc<ExplorerState>>,
    Query(query): Query<CalculatorQuery>,
) -> impl IntoResponse {
    let (netspace_tib, height, network) = if let Some(explicit) = query.netspace_tib {
        (explicit, query.height, query.network)
    } else if let Ok(val) = rpc_proxy(&state, METHOD_GET_MINING_INFO, json!({})).await
        && let Ok(info) = serde_json::from_value::<RpcChainInfo>(
            rpc_proxy(&state, METHOD_GET_CHAIN_INFO, json!({}))
                .await
                .unwrap_or(Value::Null),
        )
    {
        let bt = val["base_target"]
            .as_u64()
            .unwrap_or(nexari_poc::INITIAL_BASE_TARGET);
        let net = info.network;
        (
            estimate_netspace_tib(bt, net.params().target_block_time_secs),
            info.height,
            net,
        )
    } else {
        (1_000.0, query.height, query.network)
    };

    let estimate = calculate_farming_rewards(
        query.plot_tib,
        query.commitment_multiplier,
        netspace_tib,
        height,
        network,
    );
    Json(estimate)
}

#[cfg(test)]
mod tests {
    use super::{FarmingEstimate, build_explorer_router, calculate_farming_rewards};
    use nexari_consensus::{ChainConfig, ChainManager, build_network_genesis};
    use nexari_mempool::{MempoolConfig, TxMempool};
    use nexari_primitives::Network;
    use nexari_rpc::{
        NodeRpcState, RpcChainInfo, RpcConfig, RpcMetrics, SharedNodeContext, start_rpc_server,
    };
    use nexari_storage::RedbStore;
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::sync::{RwLock, broadcast};

    #[test]
    fn farming_calculator_scales_linearly_with_plot_and_multiplier() {
        let base = calculate_farming_rewards(10.0, 1.0, 1_000.0, 0, Network::Mainnet);
        let doubled = calculate_farming_rewards(10.0, 2.0, 1_000.0, 0, Network::Mainnet);
        assert!((doubled.expected_daily_nex - base.expected_daily_nex * 2.0).abs() < 1e-6);
        assert!((base.expected_daily_nex - 1_080.0).abs() < 1e-6);
    }

    #[tokio::test]
    async fn explorer_serves_html_overview_block_and_calculator() {
        let params = Network::Regtest.params();
        let store = RedbStore::in_memory().expect("store");
        let chain = ChainManager::new(store, ChainConfig::new(params));
        chain
            .process_block(build_network_genesis(&params))
            .expect("genesis");

        let (events_tx, _) = broadcast::channel(16);
        let rpc_handle = start_rpc_server(
            &RpcConfig {
                bind_addr: "127.0.0.1:0".to_owned(),
                enable_metrics: false,
            },
            NodeRpcState {
                context: Arc::new(RwLock::new(SharedNodeContext {
                    chain,
                    mempool: TxMempool::new(MempoolConfig::default()),
                    latest_vdf: None,
                    peer_count: 1,
                    mempool_path: None,
                })),
                events_tx,
                p2p_broadcast_tx: None,
                metrics: Arc::new(RpcMetrics::default()),
                enable_metrics: false,
            },
        )
        .await
        .expect("rpc server");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let exp_addr = listener.local_addr().expect("addr");
        let app = build_explorer_router(format!("http://{}", rpc_handle.local_addr));
        let exp_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let base_url = format!("http://{exp_addr}");

        let html = client
            .get(&base_url)
            .send()
            .await
            .expect("GET /")
            .text()
            .await
            .expect("html");
        assert!(html.contains("Nexari v2 Explorer"));

        let overview: RpcChainInfo = client
            .get(format!("{base_url}/api/overview"))
            .send()
            .await
            .expect("overview")
            .json()
            .await
            .expect("json");
        assert_eq!(overview.height, 0);

        let blk0: serde_json::Value = client
            .get(format!("{base_url}/api/block/0"))
            .send()
            .await
            .expect("block 0")
            .json()
            .await
            .expect("json");
        assert_eq!(blk0["height"], 0);

        let calc: FarmingEstimate = client
            .get(format!(
                "{base_url}/api/calculator?plot_tib=5&commitment_multiplier=1.5&netspace_tib=500"
            ))
            .send()
            .await
            .expect("calc")
            .json()
            .await
            .expect("json");
        assert!((calc.effective_tib - 7.5).abs() < 1e-6);

        exp_srv.abort();
        rpc_handle.task.abort();
    }
}
