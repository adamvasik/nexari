#![forbid(unsafe_code)]
//! `nexari-cli` — Developer CLI for Nexari v2 (`network-info`, `emission`, `hash-domain`, `rpc`, `script`, `devnet`).

mod devnet;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use nexari_consensus::block_subsidy;
use nexari_primitives::{Block, Hash256, HashDomain, Network, Transaction, TxIn, TxOut};
use nexari_script::{
    EvalContext, MAX_INPUT_CU, Script, analyze_script, compile_contract, debug_script,
    disassemble_script,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "nexari-cli", version, about = "Nexari v2 developer CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print canonical `NetworkParams` for a network preset.
    NetworkInfo {
        /// Target network (`mainnet`, `testnet`, `devnet`, `regtest`).
        #[arg(long, default_value = "mainnet")]
        network: Network,
    },
    /// Compute exact block subsidy at a given block height (NIP-002).
    Emission {
        /// Block height (`0` = genesis).
        #[arg(long)]
        height: u64,
        /// Target network (`mainnet`, `testnet`, `devnet`, `regtest`).
        #[arg(long, default_value = "mainnet")]
        network: Network,
    },
    /// Compute a NIP-001 domain-separated `BLAKE3-256` digest from hex payload.
    HashDomain {
        /// Domain tag or short name (e.g. `txid` or `nexari.txid.v1`).
        #[arg(long)]
        domain: HashDomain,
        /// Hex-encoded payload bytes (defaults to empty payload).
        #[arg(long, default_value = "")]
        hex: String,
    },
    /// Execute a JSON-RPC 2.0 call against a running `nexarid` node.
    Rpc {
        /// JSON-RPC method name (e.g. `nexari_getChainInfo`).
        method: String,
        /// JSON parameters payload (`{}` or `[...]`).
        #[arg(long, default_value = "{}")]
        params: String,
        /// Target node RPC URL.
        #[arg(long, default_value = "http://127.0.0.1:19332")]
        node_rpc: String,
    },
    /// `NexLang` compiler, static analyzer, and VM step debugger.
    Script {
        #[command(subcommand)]
        command: ScriptCommand,
    },
    /// Local multi-node `Regtest` devnet harness.
    Devnet {
        #[command(subcommand)]
        command: DevnetCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ScriptCommand {
    /// Compile a `.nex` `NexLang` contract file into `NexScript` bytecode + `MAST` commitments.
    Compile {
        /// Path to the `.nex` source file.
        file: PathBuf,
        /// Constructor parameter bindings (`--arg name=value`, repeatable).
        #[arg(long = "arg")]
        args: Vec<String>,
    },
    /// Disassemble and statically analyze hex-encoded `NexScript` bytecode.
    Analyze {
        /// Hex-encoded compiled script bytecode.
        hex: String,
    },
    /// Step-by-step trace execution of hex-encoded `NexScript` bytecode.
    Debug {
        /// Hex-encoded compiled script bytecode.
        hex: String,
        /// Hex-encoded initial stack items from bottom to top (repeatable).
        #[arg(long = "stack")]
        stack: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DevnetCommand {
    /// Start `N` local `Regtest` nodes with automated `PoC` mining & `VDF` proving.
    Up {
        /// Number of nodes in the loopback mesh.
        #[arg(long, default_value_t = 3)]
        nodes: usize,
        /// Working directory for node databases and devnet `.plot`.
        #[arg(long, default_value = "./devnet-data")]
        work_dir: PathBuf,
        /// Optional target block height before clean exit (runs until Ctrl-C if omitted).
        #[arg(long)]
        blocks: Option<u64>,
        /// Base JSON-RPC port (`base + i` for node `i`).
        #[arg(long, default_value_t = 49332)]
        base_rpc_port: u16,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::NetworkInfo { network } => {
            let params = network.params();
            println!("{}", serde_json::to_string_pretty(&params)?);
        }
        Command::Emission { height, network } => {
            let params = network.params();
            let subsidy = block_subsidy(height, &params);
            println!(
                "network={} height={} subsidy={} ({} nexa)",
                network,
                height,
                subsidy,
                subsidy.as_nexa()
            );
        }
        Command::HashDomain {
            domain,
            hex: hex_input,
        } => {
            let payload =
                hex::decode(hex_input.trim()).context("invalid hex string passed to --hex")?;
            let digest = Hash256::domain_hash(domain, &payload);
            println!("{digest}");
        }
        Command::Rpc {
            method,
            params,
            node_rpc,
        } => {
            let parsed_params: Value =
                serde_json::from_str(&params).context("invalid JSON passed to --params")?;
            let payload = json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": parsed_params,
                "id": 1
            });
            let resp: Value = reqwest::Client::new()
                .post(&node_rpc)
                .json(&payload)
                .send()
                .await
                .with_context(|| format!("RPC call to {node_rpc} failed"))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Command::Script { command } => handle_script(command)?,
        Command::Devnet { command } => match command {
            DevnetCommand::Up {
                nodes,
                work_dir,
                blocks,
                base_rpc_port,
            } => {
                let _unused_block = std::mem::size_of::<Block>();
                devnet::run_devnet(nodes, &work_dir, blocks, base_rpc_port).await?;
            }
        },
    }
    Ok(())
}

fn handle_script(command: ScriptCommand) -> anyhow::Result<()> {
    match command {
        ScriptCommand::Compile { file, args } => {
            let src = fs::read_to_string(&file)
                .with_context(|| format!("failed to read {}", file.display()))?;
            let mut arg_map = HashMap::new();
            for item in args {
                let Some((k, v)) = item.split_once('=') else {
                    bail!("expected --arg key=value, got '{item}'");
                };
                arg_map.insert(k.trim().to_owned(), v.trim().to_owned());
            }
            let compiled = compile_contract(&src, &arg_map)?;
            println!("{}", serde_json::to_string_pretty(&compiled)?);
        }
        ScriptCommand::Analyze { hex: hex_str } => {
            let raw = hex::decode(hex_str.trim()).context("invalid bytecode hex")?;
            let script = Script::new(raw);
            let disasm = disassemble_script(&script)?;
            let report = analyze_script(&script)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "disassembly": disasm,
                    "analysis": report
                }))?
            );
        }
        ScriptCommand::Debug {
            hex: hex_str,
            stack,
        } => {
            let raw = hex::decode(hex_str.trim()).context("invalid bytecode hex")?;
            let script = Script::new(raw);
            let mut initial_stack = Vec::with_capacity(stack.len());
            for item in stack {
                initial_stack.push(hex::decode(item.trim()).context("invalid stack hex")?);
            }
            let dummy_tx = Transaction {
                version: 1,
                inputs: vec![TxIn {
                    prevout: nexari_primitives::OutPoint::COINBASE,
                    sequence: u32::MAX,
                }],
                outputs: vec![TxOut {
                    value: nexari_primitives::Amount::ZERO,
                    script_commitment: Hash256::ZERO,
                    assets: Vec::new(),
                    datum_hash: None,
                }],
                lock_time: 0,
                witnesses: Vec::new(),
            };
            let ctx = EvalContext {
                tx: &dummy_tx,
                input_index: 0,
                spent_outputs: &dummy_tx.outputs,
                active_bytecode_hash: Hash256::ZERO,
                block_height: 1,
                block_timestamp: 1_735_689_600,
                cu_limit: MAX_INPUT_CU,
            };
            let trace = debug_script(&script, initial_stack, &ctx);
            println!("{}", serde_json::to_string_pretty(&trace)?);
        }
    }
    Ok(())
}
