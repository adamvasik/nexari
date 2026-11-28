#![forbid(unsafe_code)]
//! Reference `Stratum-PoC` pool server with `PPLNS` share accounting and `Prometheus` metrics.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use nexari_poc::{PlotId, compute_effective_deadline, compute_quality, scoop_index, verify_scoop};
use nexari_primitives::{Address, Hash256};
use nexari_rpc::RpcMiningInfo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::RwLock;

/// Configuration for the reference `Stratum-PoC` mining pool server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Human-readable pool operator name.
    pub name: String,
    /// HTTP bind address (e.g. `127.0.0.1:19400`).
    pub bind_addr: String,
    /// Backing `nexarid` JSON-RPC endpoint URL.
    pub node_rpc: String,
    /// Pool operator fee in basis points (`100 = 1.00%`, max `5_000 = 50%`).
    pub fee_bps: u64,
    /// Maximum effective deadline (seconds) accepted as a valid pool share.
    pub share_max_deadline: u64,
    /// Maximum number of recent shares kept in the `PPLNS` sliding window.
    pub pplns_window: usize,
}

/// Incoming partial `PoC` share submitted by a farmer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialSubmission {
    /// Hex-encoded 32-byte `PlotId`.
    pub plot_id: String,
    /// Hex-encoded 32-byte `Ed25519` plot public key.
    pub plot_pubkey: String,
    /// Matching nonce index within the plot.
    pub nonce: u64,
    /// Hex-encoded 64-byte scoop bytes.
    pub scoop_hex: String,
    /// `PoC+` commitment multiplier in basis points (`10_000 = 1.0x`).
    pub commitment_bps: u64,
    /// Farmer `Bech32m` payout address.
    pub payout_address: String,
}

/// Recorded valid share stored inside the `PPLNS` sliding window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedShare {
    /// Block height for which the share was submitted.
    pub height: u64,
    /// Farmer `Bech32m` payout address.
    pub payout_address: String,
    /// Hex-encoded `PlotId`.
    pub plot_id: String,
    /// Matching nonce.
    pub nonce: u64,
    /// Computed effective deadline in seconds.
    pub effective_deadline: u64,
    /// Normalized `PPLNS` share weight.
    pub weight: u64,
}

/// Aggregated payout allocation returned by [`compute_pplns_payouts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolPayoutPlan {
    /// Total distributable block reward input in `nexa`.
    pub total_reward_nexa: u64,
    /// Pool fee share plus integer-division dust in `nexa`.
    pub pool_fee_nexa: u64,
    /// Deterministic ordered map of `payout_address -> amount_nexa`.
    pub farmer_payouts_nexa: BTreeMap<String, u64>,
}

/// Prometheus metrics counters for pool health monitoring.
#[derive(Debug, Default)]
pub struct PoolMetrics {
    /// Total valid partial shares accepted.
    pub shares_accepted: AtomicU64,
    /// Total invalid or duplicate partial shares rejected.
    pub shares_rejected: AtomicU64,
}

/// Shared mutable state backing the `Stratum-PoC` HTTP server.
#[derive(Debug)]
pub struct PoolState {
    /// Active pool configuration.
    pub config: PoolConfig,
    /// Latest polling snapshot from `nexari_getMiningInfo`.
    pub mining_info: RwLock<Option<RpcMiningInfo>>,
    /// Sliding `PPLNS` share window.
    pub shares: RwLock<VecDeque<AcceptedShare>>,
    /// Duplicate prevention key set `(height, plot_id_hex, nonce)`.
    pub seen_shares: RwLock<HashSet<(u64, String, u64)>>,
    /// Atomic `Prometheus` counters.
    pub metrics: PoolMetrics,
}

impl PoolState {
    /// Creates an empty [`PoolState`] for `config`.
    #[must_use]
    pub fn new(config: PoolConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            mining_info: RwLock::new(None),
            shares: RwLock::new(VecDeque::new()),
            seen_shares: RwLock::new(HashSet::new()),
            metrics: PoolMetrics::default(),
        })
    }
}

/// Computes exact `PPLNS` payouts conserving `pool_fee_nexa + sum(farmers) == total_reward_nexa`.
#[must_use]
pub fn compute_pplns_payouts(
    shares: &[AcceptedShare],
    total_reward_nexa: u64,
    fee_bps: u64,
) -> PoolPayoutPlan {
    let clamped_fee_bps = fee_bps.min(5_000);
    let mut farmer_weights: BTreeMap<String, u128> = BTreeMap::new();
    let mut total_weight: u128 = 0;

    for s in shares {
        let w = u128::from(s.weight.max(1));
        *farmer_weights.entry(s.payout_address.clone()).or_insert(0) += w;
        total_weight = total_weight.saturating_add(w);
    }

    if total_weight == 0 || total_reward_nexa == 0 {
        return PoolPayoutPlan {
            total_reward_nexa,
            pool_fee_nexa: total_reward_nexa,
            farmer_payouts_nexa: BTreeMap::new(),
        };
    }

    let base_fee = (u128::from(total_reward_nexa) * u128::from(clamped_fee_bps)) / 10_000;
    let distributable = u128::from(total_reward_nexa).saturating_sub(base_fee);

    let mut distributed: u128 = 0;
    let mut farmer_payouts_nexa = BTreeMap::new();
    for (addr, weight) in farmer_weights {
        let share_u128 = (distributable.saturating_mul(weight)) / total_weight;
        let share_u64 = u64::try_from(share_u128).unwrap_or(u64::MAX);
        distributed = distributed.saturating_add(u128::from(share_u64));
        farmer_payouts_nexa.insert(addr, share_u64);
    }

    let pool_fee_nexa =
        total_reward_nexa.saturating_sub(u64::try_from(distributed).unwrap_or(total_reward_nexa));
    PoolPayoutPlan {
        total_reward_nexa,
        pool_fee_nexa,
        farmer_payouts_nexa,
    }
}

/// Builds the `axum::Router` exposing `/pool/*` endpoints and `/metrics`.
pub fn build_pool_router(state: Arc<PoolState>) -> Router {
    Router::new()
        .route("/pool/info", get(handle_pool_info))
        .route("/pool/submit-partial", post(handle_submit_partial))
        .route("/pool/farmers", get(handle_farmers))
        .route("/pool/payouts", get(handle_payouts))
        .route("/metrics", get(handle_metrics))
        .with_state(state)
}

async fn handle_pool_info(State(state): State<Arc<PoolState>>) -> impl IntoResponse {
    let mining_info = state.mining_info.read().await.clone();
    let window_len = state.shares.read().await.len();
    Json(json!({
        "name": state.config.name,
        "fee_bps": state.config.fee_bps,
        "share_max_deadline": state.config.share_max_deadline,
        "pplns_window": state.config.pplns_window,
        "active_window_shares": window_len,
        "mining_info": mining_info,
    }))
}

struct ValidatedPartial {
    norm_plot_id: String,
    payout_address: String,
    nonce: u64,
    deadline: u64,
    commitment_bps: u64,
}

fn validate_partial_submission(
    sub: &PartialSubmission,
    info: &RpcMiningInfo,
    share_max_deadline: u64,
) -> Result<ValidatedPartial, &'static str> {
    let addr = Address::decode(&sub.payout_address).map_err(|_| "invalid payout address")?;
    if addr.network != info.network {
        return Err("address network mismatch");
    }
    let plot_id = sub
        .plot_id
        .parse::<Hash256>()
        .map_err(|_| "invalid plot_id hex")?;
    let plot_pk_bytes =
        hex::decode(sub.plot_pubkey.trim()).map_err(|_| "invalid plot_pubkey hex")?;
    if plot_pk_bytes.len() != 32 {
        return Err("plot_pubkey must be 32 bytes");
    }
    let scoop_vec = hex::decode(sub.scoop_hex.trim()).map_err(|_| "invalid scoop_hex")?;
    let scoop: [u8; 64] = scoop_vec.try_into().map_err(|_| "scoop must be 64 bytes")?;
    let gen_sig = info
        .generation_signature
        .parse::<Hash256>()
        .map_err(|_| "invalid cached generation_signature")?;

    let expected_scoop = scoop_index(&gen_sig);
    if !verify_scoop(PlotId(plot_id), sub.nonce, expected_scoop, &scoop) {
        return Err("invalid NexPlot scoop proof");
    }
    let quality = compute_quality(&gen_sig, &scoop);
    let deadline = compute_effective_deadline(quality, info.base_target, sub.commitment_bps)
        .map_err(|_| "commitment_bps out of consensus bounds")?;
    if deadline > share_max_deadline {
        return Err("deadline exceeds share_max_deadline");
    }
    Ok(ValidatedPartial {
        norm_plot_id: hex::encode(plot_id.0),
        payout_address: sub.payout_address.clone(),
        nonce: sub.nonce,
        deadline,
        commitment_bps: sub.commitment_bps,
    })
}

async fn handle_submit_partial(
    State(state): State<Arc<PoolState>>,
    Json(sub): Json<PartialSubmission>,
) -> (StatusCode, Json<Value>) {
    let Some(info) = state.mining_info.read().await.clone() else {
        state
            .metrics
            .shares_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "accepted": false, "reason": "node mining info unavailable" })),
        );
    };

    let validated = match validate_partial_submission(&sub, &info, state.config.share_max_deadline)
    {
        Ok(v) => v,
        Err(reason) => {
            state
                .metrics
                .shares_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "accepted": false, "reason": reason })),
            );
        }
    };

    {
        let mut seen = state.seen_shares.write().await;
        if !seen.insert((info.height, validated.norm_plot_id.clone(), validated.nonce)) {
            state
                .metrics
                .shares_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::CONFLICT,
                Json(json!({ "accepted": false, "reason": "duplicate share" })),
            );
        }
    }

    let share = AcceptedShare {
        height: info.height,
        payout_address: validated.payout_address,
        plot_id: validated.norm_plot_id,
        nonce: validated.nonce,
        effective_deadline: validated.deadline,
        weight: validated.commitment_bps.max(10_000),
    };
    {
        let mut guard = state.shares.write().await;
        guard.push_back(share);
        while guard.len() > state.config.pplns_window.max(1) {
            guard.pop_front();
        }
    }

    state
        .metrics
        .shares_accepted
        .fetch_add(1, Ordering::Relaxed);
    (
        StatusCode::OK,
        Json(json!({
            "accepted": true,
            "height": info.height,
            "effective_deadline": validated.deadline
        })),
    )
}

async fn handle_farmers(State(state): State<Arc<PoolState>>) -> impl IntoResponse {
    let guard = state.shares.read().await;
    let mut by_addr: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for s in guard.iter() {
        let entry = by_addr.entry(s.payout_address.clone()).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(s.weight);
    }
    Json(by_addr)
}

async fn handle_payouts(State(state): State<Arc<PoolState>>) -> impl IntoResponse {
    let shares: Vec<AcceptedShare> = state.shares.read().await.iter().cloned().collect();
    let reward = state
        .mining_info
        .read()
        .await
        .as_ref()
        .map_or(2_500_000_000, |m| m.coinbase_subsidy_nexa);
    let plan = compute_pplns_payouts(&shares, reward, state.config.fee_bps);
    Json(plan)
}

async fn handle_metrics(State(state): State<Arc<PoolState>>) -> impl IntoResponse {
    let window_len = state.shares.read().await.len();
    let body = format!(
        "# HELP nexari_pool_shares_accepted Total valid partial shares accepted\n\
         # TYPE nexari_pool_shares_accepted counter\n\
         nexari_pool_shares_accepted {}\n\
         # HELP nexari_pool_shares_rejected Total rejected shares\n\
         # TYPE nexari_pool_shares_rejected counter\n\
         nexari_pool_shares_rejected {}\n\
         # HELP nexari_pool_pplns_window_len Shares currently inside PPLNS window\n\
         # TYPE nexari_pool_pplns_window_len gauge\n\
         nexari_pool_pplns_window_len {window_len}\n",
        state.metrics.shares_accepted.load(Ordering::Relaxed),
        state.metrics.shares_rejected.load(Ordering::Relaxed),
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        AcceptedShare, PartialSubmission, PoolConfig, PoolState, build_pool_router,
        compute_pplns_payouts,
    };
    use nexari_crypto::SecretKey;
    use nexari_poc::{PlotId, extract_scoop, generate_nonce, scoop_index};
    use nexari_primitives::{Address, Hash256, HashDomain, Network};
    use nexari_rpc::RpcMiningInfo;
    use serde_json::Value;
    use tokio::net::TcpListener;

    #[test]
    fn pplns_payouts_conserve_total_reward_without_loss() {
        let shares = vec![
            AcceptedShare {
                height: 1,
                payout_address: "rnex1pa".to_owned(),
                plot_id: "01".to_owned(),
                nonce: 0,
                effective_deadline: 10,
                weight: 10_000,
            },
            AcceptedShare {
                height: 1,
                payout_address: "rnex1pb".to_owned(),
                plot_id: "02".to_owned(),
                nonce: 1,
                effective_deadline: 12,
                weight: 20_000,
            },
        ];
        let total = 2_500_000_001;
        let plan = compute_pplns_payouts(&shares, total, 100);
        let sum_farmers: u64 = plan.farmer_payouts_nexa.values().sum();
        assert_eq!(plan.pool_fee_nexa + sum_farmers, total);
        assert!(plan.farmer_payouts_nexa["rnex1pb"] > plan.farmer_payouts_nexa["rnex1pa"]);
    }

    #[tokio::test]
    async fn pool_server_verifies_real_scoop_and_rejects_duplicates() {
        let state = PoolState::new(PoolConfig {
            name: "test-pool".to_owned(),
            bind_addr: "127.0.0.1:0".to_owned(),
            node_rpc: "http://127.0.0.1:49332".to_owned(),
            fee_bps: 100,
            share_max_deadline: u64::MAX,
            pplns_window: 100,
        });

        let gen_sig = Hash256::domain_hash(HashDomain::PocChallenge, b"pool-test-challenge");
        *state.mining_info.write().await = Some(RpcMiningInfo {
            network: Network::Regtest,
            height: 7,
            prev_block_hash: hex::encode([0u8; 32]),
            prev_block_timestamp: 1_735_689_600,
            generation_signature: hex::encode(gen_sig.0),
            scoop_index: scoop_index(&gen_sig),
            base_target: nexari_poc::INITIAL_BASE_TARGET,
            vdf_iterations: 100,
            target_block_time_secs: 5,
            coinbase_subsidy_nexa: 2_500_000_000,
            has_vdf_proof: true,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = build_pool_router(state);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let sk = SecretKey::from_bytes([0x91u8; 32]);
        let pk = sk.public_key();
        let plot_id = PlotId::derive(&pk.0, &Hash256::ZERO);
        let nonce_bytes = generate_nonce(plot_id, 0);
        let scoop = extract_scoop(&nonce_bytes, scoop_index(&gen_sig)).expect("scoop");
        let payout = Address::v1(Network::Regtest, Hash256::from_bytes(pk.0)).to_string();

        let sub = PartialSubmission {
            plot_id: hex::encode(plot_id.0.0),
            plot_pubkey: hex::encode(pk.0),
            nonce: 0,
            scoop_hex: hex::encode(scoop),
            commitment_bps: 10_000,
            payout_address: payout,
        };

        let client = reqwest::Client::new();
        let url = format!("http://{addr}");

        let ok_res: Value = client
            .post(format!("{url}/pool/submit-partial"))
            .json(&sub)
            .send()
            .await
            .expect("submit")
            .json()
            .await
            .expect("json");
        assert_eq!(ok_res["accepted"], true);

        // Duplicate share rejected with 409
        let dup_resp = client
            .post(format!("{url}/pool/submit-partial"))
            .json(&sub)
            .send()
            .await
            .expect("dup");
        assert_eq!(dup_resp.status(), reqwest::StatusCode::CONFLICT);

        // Tampered scoop rejected with 400
        let mut bad = sub;
        bad.nonce = 1;
        let bad_resp = client
            .post(format!("{url}/pool/submit-partial"))
            .json(&bad)
            .send()
            .await
            .expect("bad");
        assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        srv.abort();
    }
}
