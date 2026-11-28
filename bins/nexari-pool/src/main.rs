#![forbid(unsafe_code)]
//! `nexari-pool` — Reference `Stratum-PoC` pool server binary.

use anyhow::Context;
use clap::Parser;
use nexari_pool::{PoolConfig, PoolState, build_pool_router};
use nexari_rpc::{METHOD_GET_MINING_INFO, RpcMiningInfo};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "nexari-pool",
    version,
    about = "Nexari v2 reference Stratum-PoC pool server"
)]
struct Args {
    /// Pool display name.
    #[arg(long, default_value = "Nexari Community Pool")]
    name: String,
    /// Socket bind address for pool HTTP endpoints & `/metrics`.
    #[arg(long, default_value = "127.0.0.1:19400")]
    bind: String,
    /// JSON-RPC URL of the upstream `nexarid` node.
    #[arg(long, default_value = "http://127.0.0.1:19332")]
    node_rpc: String,
    /// Pool fee in basis points (`100 = 1%`).
    #[arg(long, default_value_t = 100)]
    fee_bps: u64,
    /// Maximum partial share effective deadline (seconds).
    #[arg(long, default_value_t = u64::MAX)]
    share_max_deadline: u64,
    /// Sliding `PPLNS` window size in shares.
    #[arg(long, default_value_t = 1_000)]
    pplns_window: usize,
    /// Node `nexari_getMiningInfo` polling interval in milliseconds.
    #[arg(long, default_value_t = 500)]
    poll_ms: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let cfg = PoolConfig {
        name: args.name,
        bind_addr: args.bind.clone(),
        node_rpc: args.node_rpc.clone(),
        fee_bps: args.fee_bps,
        share_max_deadline: args.share_max_deadline,
        pplns_window: args.pplns_window,
    };
    let state = PoolState::new(cfg);

    let poll_state = std::sync::Arc::clone(&state);
    let poll_url = args.node_rpc;
    let poll_interval = Duration::from_millis(args.poll_ms.max(100));
    let poller = tokio::spawn(async move {
        let client = reqwest::Client::new();
        let req = json!({
            "jsonrpc": "2.0",
            "method": METHOD_GET_MINING_INFO,
            "params": {},
            "id": 1
        });
        loop {
            if let Ok(resp) = client.post(&poll_url).json(&req).send().await
                && let Ok(val) = resp.json::<Value>().await
                && let Ok(info) = serde_json::from_value::<RpcMiningInfo>(val["result"].clone())
            {
                *poll_state.mining_info.write().await = Some(info);
            } else {
                warn!("pool failed to refresh mining info from node");
            }
            tokio::time::sleep(poll_interval).await;
        }
    });

    let listener = TcpListener::bind(&args.bind)
        .await
        .with_context(|| format!("failed to bind pool HTTP server on {}", args.bind))?;
    info!(bind = %listener.local_addr()?, "nexari-pool listening");
    let app = build_pool_router(state);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("nexari-pool shutting down");
        })
        .await?;

    poller.abort();
    Ok(())
}
