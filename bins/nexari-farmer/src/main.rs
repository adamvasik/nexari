#![forbid(unsafe_code)]
//! `nexari-farmer` — Low-power async Proof-of-Capacity disk scanner and block farmer.

use anyhow::{Context, bail};
use clap::Parser;
use nexari_crypto::{SecretKey, merkle_root};
use nexari_poc::{
    IDEAL_BLOCK_TIME_SECS, INITIAL_BASE_TARGET, PlotId, ScanMatch, scan_plot_directory,
};
use nexari_primitives::{
    Address, Amount, Block, BlockHeader, Decode, Encode, Hash256, Transaction, TxOut,
    VdfProofPayload,
};
use nexari_rpc::{
    METHOD_GET_BLOCK_TEMPLATE, METHOD_SUBMIT_BLOCK, RpcBlockTemplate, RpcVdfSubmission,
};
use nexari_script::p2tr_key_path_commitment;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "nexari-farmer",
    version,
    about = "Nexari v2 Proof-of-Capacity farmer"
)]
struct Args {
    /// JSON-RPC URL of the `nexarid` node or pool server.
    #[arg(long, default_value = "http://127.0.0.1:19332")]
    node_rpc: String,
    /// Directories containing `.plot` files.
    #[arg(long = "plot-dir", required = true)]
    plot_dirs: Vec<PathBuf>,
    /// Optional 64-char hex generation signature to run an immediate local scoop scan.
    #[arg(long)]
    scan_challenge: Option<Hash256>,
    /// Base target used when running `--scan-challenge`.
    #[arg(long, default_value_t = INITIAL_BASE_TARGET)]
    base_target: u64,
    /// `PoC+` commitment multiplier in basis points (`10_000 = 1.0x`).
    #[arg(long, default_value_t = 10_000)]
    commitment_bps: u64,
    /// Run continuously as an async RPC farmer submitting solved blocks to `nexarid`.
    #[arg(long, default_value_t = false)]
    daemon: bool,
    /// Node polling interval in milliseconds when `--daemon` is enabled.
    #[arg(long, default_value_t = 500)]
    poll_ms: u64,
    /// Hex-encoded 32-byte Ed25519 plot signing key used in `--daemon` mode.
    #[arg(long)]
    farmer_key_hex: Option<String>,
    /// Path to file containing 64-char hex Ed25519 plot signing key for `--daemon` mode.
    #[arg(long)]
    farmer_key_file: Option<PathBuf>,
    /// `Bech32m` reward address receiving coinbase subsidy + fees (defaults to farmer key-path address).
    #[arg(long)]
    reward_address: Option<Address>,
}

fn load_farmer_key(args: &Args) -> anyhow::Result<SecretKey> {
    let hex_str = if let Some(h) = &args.farmer_key_hex {
        h.trim().to_owned()
    } else if let Some(path) = &args.farmer_key_file {
        fs::read_to_string(path)
            .with_context(|| format!("failed to read farmer key file {}", path.display()))?
            .trim()
            .to_owned()
    } else {
        bail!("--daemon mode requires --farmer-key-hex or --farmer-key-file");
    };
    let bytes = hex::decode(hex_str).context("farmer key must be valid hex")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("farmer key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(SecretKey::from_bytes(arr))
}

fn scan_best_match(
    plot_dirs: &[PathBuf],
    gen_sig: &Hash256,
    base_target: u64,
    commitment_bps: u64,
) -> anyhow::Result<Option<ScanMatch>> {
    let mut best: Option<ScanMatch> = None;
    for dir in plot_dirs {
        if let Some(candidate) = scan_plot_directory(dir, gen_sig, base_target, commitment_bps)?
            && best
                .as_ref()
                .is_none_or(|b| candidate.effective_deadline < b.effective_deadline)
        {
            best = Some(candidate);
        }
    }
    Ok(best)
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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn assemble_signed_block(
    tpl: &RpcBlockTemplate,
    vdf_sub: &RpcVdfSubmission,
    candidate: ScanMatch,
    farmer_sk: &SecretKey,
    reward_commitment: Hash256,
    commitment_bps: u64,
) -> anyhow::Result<Block> {
    let prev_block_hash = tpl.mining_info.prev_block_hash.parse::<Hash256>()?;
    let generation_signature = tpl.mining_info.generation_signature.parse::<Hash256>()?;
    let vdf_output = hex::decode(vdf_sub.output_hex.trim())?;
    let vdf_proof = hex::decode(vdf_sub.proof_hex.trim())?;

    let reward_nexa = tpl
        .mining_info
        .coinbase_subsidy_nexa
        .saturating_add(tpl.total_fees_nexa);
    let coinbase = Transaction::new_coinbase(
        tpl.mining_info.height,
        vec![TxOut {
            value: Amount::from_nexa(reward_nexa),
            script_commitment: reward_commitment,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );

    let mut transactions = Vec::with_capacity(1 + tpl.transactions_hex.len());
    transactions.push(coinbase);
    for tx_hex in &tpl.transactions_hex {
        let tx_bytes = hex::decode(tx_hex.trim())?;
        transactions.push(Transaction::decode_exact(&tx_bytes)?);
    }

    let txids: Vec<Hash256> = transactions.iter().map(Transaction::txid).collect();
    let wtxids: Vec<Hash256> = transactions.iter().map(Transaction::wtxid).collect();
    let block_ts = tpl
        .mining_info
        .prev_block_timestamp
        .saturating_add(candidate.effective_deadline)
        .max(now_unix_secs());

    let mut header = BlockHeader {
        version: 1,
        height: tpl.mining_info.height,
        timestamp: block_ts,
        prev_block_hash,
        tx_merkle_root: merkle_root(&txids),
        witness_merkle_root: merkle_root(&wtxids),
        utxo_commitment: Hash256::ZERO,
        base_target: tpl.mining_info.base_target,
        generation_signature,
        plot_id: candidate.plot_id.0,
        plot_pubkey: farmer_sk.public_key().0,
        nonce: candidate.nonce,
        scoop: candidate.scoop,
        commitment_bps,
        vdf: VdfProofPayload {
            output: vdf_output,
            proof: vdf_proof,
            iterations: vdf_sub.iterations,
        },
        signature: [0u8; 64],
    };
    header.signature = farmer_sk.sign(&header.signing_hash()).0;

    Ok(Block {
        header,
        transactions,
    })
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

    if let Some(gen_sig) = args.scan_challenge {
        let start = Instant::now();
        let best = scan_best_match(
            &args.plot_dirs,
            &gen_sig,
            args.base_target,
            args.commitment_bps,
        )?;
        let elapsed = start.elapsed();
        if let Some(m) = best {
            info!(
                plot_id = %m.plot_id.0,
                nonce = m.nonce,
                quality = m.quality,
                effective_deadline_secs = m.effective_deadline,
                scan_ms = elapsed.as_millis(),
                "best PoC deadline found"
            );
        } else {
            warn!(
                scan_ms = elapsed.as_millis(),
                "no .plot files found in configured directories"
            );
        }
        return Ok(());
    }

    if !args.daemon {
        info!(
            node_rpc = %args.node_rpc,
            plot_dirs = ?args.plot_dirs,
            ideal_block_time_secs = IDEAL_BLOCK_TIME_SECS,
            "nexari-farmer ready (pass --scan-challenge for offline scan or --daemon for RPC loop)"
        );
        return Ok(());
    }

    run_daemon(&args).await
}

async fn run_daemon(args: &Args) -> anyhow::Result<()> {
    let farmer_sk = load_farmer_key(args)?;
    let farmer_pub = farmer_sk.public_key();
    let expected_plot_id = PlotId::derive(&farmer_pub.0, &Hash256::ZERO);
    let reward_commitment = args.reward_address.map_or_else(
        || p2tr_key_path_commitment(&farmer_pub, None),
        |a| a.commitment,
    );

    let client = reqwest::Client::new();
    let poll_interval = Duration::from_millis(args.poll_ms.max(50));
    let mut last_submitted: Option<(u64, String)> = None;

    info!(
        node_rpc = %args.node_rpc,
        plot_id = %expected_plot_id.0,
        "nexari-farmer daemon started"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("nexari-farmer received shutdown signal");
                break;
            }
            () = tokio::time::sleep(poll_interval) => {
                let tpl_val = match rpc_call(&client, &args.node_rpc, METHOD_GET_BLOCK_TEMPLATE, json!({})).await {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(%err, "failed to poll nexari_getBlockTemplate");
                        continue;
                    }
                };
                let tpl: RpcBlockTemplate = match serde_json::from_value(tpl_val) {
                    Ok(t) => t,
                    Err(err) => {
                        warn!(%err, "invalid block template payload");
                        continue;
                    }
                };

                let Some(vdf_sub) = tpl.vdf.clone() else {
                    continue;
                };
                if last_submitted.as_ref() == Some(&(tpl.mining_info.height, tpl.mining_info.generation_signature.clone())) {
                    continue;
                }
                let Ok(gen_sig) = tpl.mining_info.generation_signature.parse::<Hash256>() else {
                    continue;
                };

                let dirs = args.plot_dirs.clone();
                let bt = tpl.mining_info.base_target;
                let bps = args.commitment_bps;
                let scan_res = tokio::task::spawn_blocking(move || scan_best_match(&dirs, &gen_sig, bt, bps))
                    .await
                    .context("plot scanner panicked")??;

                let Some(best_match) = scan_res else {
                    continue;
                };
                if best_match.plot_id != expected_plot_id {
                    warn!(
                        matched = %best_match.plot_id.0,
                        expected = %expected_plot_id.0,
                        "matching plot_id does not match --farmer-key; skipping submission"
                    );
                    continue;
                }

                let target_ts = tpl
                    .mining_info
                    .prev_block_timestamp
                    .saturating_add(best_match.effective_deadline);
                let now = now_unix_secs();
                if target_ts > now {
                    continue;
                }

                let block = assemble_signed_block(
                    &tpl,
                    &vdf_sub,
                    best_match,
                    &farmer_sk,
                    reward_commitment,
                    args.commitment_bps,
                )?;
                let raw_hex = hex::encode(block.encode_to_vec());
                match rpc_call(&client, &args.node_rpc, METHOD_SUBMIT_BLOCK, json!({ "hex": raw_hex })).await {
                    Ok(res) => {
                        info!(
                            height = tpl.mining_info.height,
                            nonce = best_match.nonce,
                            deadline = best_match.effective_deadline,
                            status = %res["status"],
                            "submitted PoC block to node"
                        );
                        last_submitted = Some((tpl.mining_info.height, tpl.mining_info.generation_signature));
                    }
                    Err(err) => {
                        warn!(height = tpl.mining_info.height, %err, "block submission rejected");
                    }
                }
            }
        }
    }

    Ok(())
}
