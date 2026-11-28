#![forbid(unsafe_code)]
//! `nexari-explorer` — Lightweight block explorer & farming profitability calculator web server.

use anyhow::Context;
use clap::Parser;
use nexari_explorer::build_explorer_router;
use tokio::net::TcpListener;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "nexari-explorer",
    version,
    about = "Nexari v2 lightweight block explorer"
)]
struct Args {
    /// Socket bind address for HTTP explorer UI & REST API.
    #[arg(long, default_value = "127.0.0.1:19480")]
    bind: String,
    /// JSON-RPC URL of the upstream `nexarid` node.
    #[arg(long, default_value = "http://127.0.0.1:19332")]
    node_rpc: String,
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
    let listener = TcpListener::bind(&args.bind)
        .await
        .with_context(|| format!("failed to bind explorer on {}", args.bind))?;
    info!(
        bind = %listener.local_addr()?,
        node_rpc = %args.node_rpc,
        "nexari-explorer listening"
    );

    let app = build_explorer_router(args.node_rpc);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("nexari-explorer shutting down");
        })
        .await?;
    Ok(())
}
