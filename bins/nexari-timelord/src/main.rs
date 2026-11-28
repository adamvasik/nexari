#![forbid(unsafe_code)]
//! `nexari-timelord` — Wesolowski class-group `VDF` computation and RPC infusion service.

use anyhow::{Context, bail};
use clap::Parser;
use nexari_crypto::{ClassGroupVdf, VdfVerifier};
use nexari_primitives::{Hash256, Network};
use nexari_rpc::{
    METHOD_GET_MINING_INFO, METHOD_SUBMIT_VDF_PROOF, RpcMiningInfo, RpcVdfSubmission,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "nexari-timelord",
    version,
    about = "Nexari v2 Wesolowski VDF timelord"
)]
struct Args {
    /// Target network (`mainnet`, `testnet`, `devnet`, `regtest`).
    #[arg(long, default_value = "mainnet")]
    network: Network,
    /// JSON-RPC URL of the `nexarid` node.
    #[arg(long, default_value = "http://127.0.0.1:19332")]
    node_rpc: String,
    /// Optional 64-char hex challenge to compute and verify a Wesolowski `VDF` proof immediately.
    #[arg(long)]
    challenge: Option<Hash256>,
    /// Override sequential `VDF` iteration count (defaults to network preset).
    #[arg(long)]
    iterations: Option<u64>,
    /// Run continuously as an async RPC daemon feeding VDF proofs to `nexarid`.
    #[arg(long, default_value_t = false)]
    daemon: bool,
    /// Node polling interval in milliseconds when `--daemon` is enabled.
    #[arg(long, default_value_t = 500)]
    poll_ms: u64,
}

async fn rpc_call(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> anyhow::Result<Value> {
    let payload = json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1
    });
    let resp: Value = client
        .post(url)
        .json(&payload)
        .send()
        .await
        .with_context(|| format!("failed to reach node RPC at {url}"))?
        .json()
        .await
        .context("failed to decode node JSON-RPC response")?;
    if let Some(err) = resp.get("error") {
        bail!("JSON-RPC error from {method}: {err}");
    }
    Ok(resp["result"].clone())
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
    let params = args.network.params();
    let iterations = args.iterations.unwrap_or(params.vdf_iterations_per_block);

    if let Some(challenge) = args.challenge {
        let vdf = ClassGroupVdf::for_network(args.network);
        let prove_start = Instant::now();
        let result = vdf.prove(&challenge, iterations);
        let prove_ms = prove_start.elapsed().as_millis();

        let verify_start = Instant::now();
        vdf.verify_proof(&challenge, &result.output, &result.proof, iterations)?;
        let verify_ms = verify_start.elapsed().as_millis();

        info!(
            network = %args.network,
            iterations,
            prove_ms,
            verify_ms,
            output_hex = %hex::encode(&result.output),
            proof_hex = %hex::encode(&result.proof),
            "Wesolowski VDF proof computed and verified"
        );
        return Ok(());
    }

    if !args.daemon {
        info!(
            network = %args.network,
            node_rpc = %args.node_rpc,
            iterations,
            "nexari-timelord ready (pass --challenge for one-shot or --daemon for RPC loop)"
        );
        return Ok(());
    }

    run_daemon(&args).await
}

async fn run_daemon(args: &Args) -> anyhow::Result<()> {
    let client = reqwest::Client::new();
    let poll_interval = Duration::from_millis(args.poll_ms.max(50));
    let mut last_proven: Option<(u64, String)> = None;

    info!(
        node_rpc = %args.node_rpc,
        poll_ms = args.poll_ms,
        "nexari-timelord daemon started"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("nexari-timelord received shutdown signal");
                break;
            }
            () = tokio::time::sleep(poll_interval) => {
                let info_val = match rpc_call(&client, &args.node_rpc, METHOD_GET_MINING_INFO, json!({})).await {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(%err, "failed to poll nexari_getMiningInfo");
                        continue;
                    }
                };
                let mining_info: RpcMiningInfo = match serde_json::from_value(info_val) {
                    Ok(m) => m,
                    Err(err) => {
                        warn!(%err, "invalid mining info payload");
                        continue;
                    }
                };

                if mining_info.has_vdf_proof
                    || last_proven.as_ref() == Some(&(mining_info.height, mining_info.generation_signature.clone()))
                {
                    continue;
                }

                let Ok(challenge) = mining_info.generation_signature.parse::<Hash256>() else {
                    warn!("invalid generation_signature hex from node");
                    continue;
                };
                let network = mining_info.network;
                let iters = args.iterations.unwrap_or(mining_info.vdf_iterations);

                let start = Instant::now();
                let proof_res = tokio::task::spawn_blocking(move || {
                    let vdf = ClassGroupVdf::for_network(network);
                    vdf.prove(&challenge, iters)
                })
                .await
                .context("VDF worker task panicked")?;
                let elapsed_ms = start.elapsed().as_millis();

                let submission = RpcVdfSubmission {
                    height: mining_info.height,
                    generation_signature: mining_info.generation_signature.clone(),
                    output_hex: hex::encode(proof_res.output),
                    proof_hex: hex::encode(proof_res.proof),
                    iterations: iters,
                };
                let sub_json = serde_json::to_value(&submission)?;
                match rpc_call(&client, &args.node_rpc, METHOD_SUBMIT_VDF_PROOF, sub_json).await {
                    Ok(_) => {
                        info!(
                            height = mining_info.height,
                            iterations = iters,
                            elapsed_ms,
                            "submitted Wesolowski VDF proof to node"
                        );
                        last_proven = Some((mining_info.height, mining_info.generation_signature));
                    }
                    Err(err) => {
                        warn!(height = mining_info.height, %err, "VDF proof submission rejected");
                    }
                }
            }
        }
    }

    Ok(())
}
