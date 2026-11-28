#![forbid(unsafe_code)]
//! `nexari-wallet` — HD wallet (`BIP-39`, `SLIP-10`, `Argon2id` keystore, `PSBT`, `Plot-NFT`, `ratatui` TUI).

mod tui;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use nexari_consensus::DEFAULT_COINBASE_MATURITY;
use nexari_primitives::{
    Address, Amount, Encode, Hash256, Network, OutPoint, Transaction, TxIn, TxOut,
};
use nexari_rpc::{
    METHOD_GET_CHAIN_INFO, METHOD_GET_UTXOS_BY_SCRIPT, METHOD_SEND_RAW_TX, RpcChainInfo,
    RpcUtxoItem,
};
use nexari_script::{SighashType, p2tr_key_path_commitment};
use nexari_wallet_core::{
    EncryptedKeystore, ExtendedKey, KdfParams, KeystoreSecret, Psbt, PsbtInput, WalletUtxo,
    change_path, create_plot_nft_record, generate_mnemonic_24, mnemonic_to_seed, plot_path,
    receive_path, select_coins,
};
use serde_json::{Value, json};
use std::env;
use std::path::PathBuf;
use tui::{WalletDashboardState, run_tui};

#[derive(Debug, Parser)]
#[command(
    name = "nexari-wallet",
    version,
    about = "Nexari v2 HD wallet CLI & TUI"
)]
struct Cli {
    /// Target network (`mainnet`, `testnet`, `devnet`, `regtest`).
    #[arg(long, default_value = "mainnet", global = true)]
    network: Network,
    /// Encrypted keystore file path.
    #[arg(long, default_value = "./wallet.nex", global = true)]
    wallet: PathBuf,
    /// JSON-RPC URL of a running `nexarid` node.
    #[arg(long, default_value = "http://127.0.0.1:19332", global = true)]
    node_rpc: String,
    /// Wallet encryption passphrase (falls back to `NEXARI_WALLET_PASSPHRASE`).
    #[arg(long, global = true)]
    passphrase: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a fresh 24-word `BIP-39` / `SLIP-10` encrypted keystore.
    Init {
        /// Optional `BIP-39` passphrase salt.
        #[arg(long, default_value = "")]
        bip39_passphrase: String,
    },
    /// Restore an encrypted keystore from an existing 24-word `BIP-39` mnemonic.
    Restore {
        /// Space-separated 24-word recovery phrase.
        #[arg(long)]
        mnemonic: String,
        /// Optional `BIP-39` passphrase salt.
        #[arg(long, default_value = "")]
        bip39_passphrase: String,
    },
    /// Derive and display a `Bech32m` receiving or change address.
    Address {
        /// Derive a change address instead of a receiving address.
        #[arg(long, default_value_t = false)]
        change: bool,
        /// Explicit derivation index (if omitted, advances and saves the next unused index).
        #[arg(long)]
        index: Option<u32>,
    },
    /// Query confirmed & mature spendable balances across derived wallet addresses.
    Balance {
        /// Maximum address gap to scan beyond tracked index.
        #[arg(long, default_value_t = 20)]
        scan_gap: u32,
    },
    /// Build, sign, and broadcast a transaction using Branch-and-Bound coin selection.
    Send {
        /// Recipient `Bech32m` address.
        #[arg(long)]
        to: String,
        /// Amount in `nexa` (`1 NEX = 100_000_000 nexa`).
        #[arg(long)]
        amount_nexa: u64,
        /// Fee rate in `nexa` per `1,000` bytes.
        #[arg(long, default_value_t = 1_000)]
        fee_rate: u64,
        /// Maximum address gap to scan for spendable UTXOs.
        #[arg(long, default_value_t = 20)]
        scan_gap: u32,
    },
    /// Offline & multi-party `PSBT` workflow commands.
    Psbt {
        #[command(subcommand)]
        command: PsbtCommand,
    },
    /// Non-custodial `Plot-NFT` pooling identity management.
    PlotNft {
        #[command(subcommand)]
        command: PlotNftCommand,
    },
    /// Launch the interactive `ratatui` wallet dashboard.
    Tui {
        /// Maximum address gap to scan for initial balances.
        #[arg(long, default_value_t = 20)]
        scan_gap: u32,
    },
}

#[derive(Debug, Subcommand)]
enum PsbtCommand {
    /// Construct an unsigned `PSBT` hex payload from wallet UTXOs.
    Create {
        /// Recipient `Bech32m` address.
        #[arg(long)]
        to: String,
        /// Amount in `nexa`.
        #[arg(long)]
        amount_nexa: u64,
        /// Fee rate in `nexa` per `1,000` bytes.
        #[arg(long, default_value_t = 1_000)]
        fee_rate: u64,
    },
    /// Sign matching inputs in a `PSBT` hex payload offline.
    Sign {
        /// Hex-encoded `PSBT` payload.
        #[arg(long)]
        psbt: String,
    },
    /// Combine two `PSBT` hex payloads from separate signers.
    Combine {
        /// First `PSBT` hex payload.
        #[arg(long)]
        first: String,
        /// Second `PSBT` hex payload.
        #[arg(long)]
        second: String,
    },
    /// Finalize witnesses and optionally broadcast the signed transaction.
    Finalize {
        /// Hex-encoded `PSBT` payload.
        #[arg(long)]
        psbt: String,
        /// Broadcast finalized transaction to `--node-rpc`.
        #[arg(long, default_value_t = false)]
        broadcast: bool,
    },
    /// Inspect inputs and outputs of a `PSBT` hex payload as JSON.
    Inspect {
        /// Hex-encoded `PSBT` payload.
        #[arg(long)]
        psbt: String,
    },
}

#[derive(Debug, Subcommand)]
enum PlotNftCommand {
    /// Derive and register a new `Plot-NFT` pooling identity in the keystore.
    Create {
        /// Human-readable label for this plot contract.
        #[arg(long, default_value = "default")]
        label: String,
        /// Optional pool payout `Bech32m` address bound via `datum_hash`.
        #[arg(long)]
        pool_address: Option<String>,
    },
    /// List registered `Plot-NFT` identities.
    List,
    /// Print raw 32-byte `Ed25519` hex plot signing key for `nexari-farmer --daemon`.
    ExportKey {
        /// `Plot-NFT` index under `m/12381'/9332'/0'/<index>'`.
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
}

fn require_passphrase(cli: &Cli) -> anyhow::Result<String> {
    if let Some(p) = &cli.passphrase {
        return Ok(p.clone());
    }
    if let Ok(p) = env::var("NEXARI_WALLET_PASSPHRASE")
        && !p.is_empty()
    {
        return Ok(p);
    }
    bail!("passphrase required: pass --passphrase or set NEXARI_WALLET_PASSPHRASE");
}

fn unlock_keystore_and_seed(cli: &Cli) -> anyhow::Result<(EncryptedKeystore, [u8; 64])> {
    let pass = require_passphrase(cli)?;
    let ks = EncryptedKeystore::load_from_file(&cli.wallet)
        .with_context(|| format!("failed to load keystore {}", cli.wallet.display()))?;
    let secret = ks.unlock(&pass)?;
    let seed = mnemonic_to_seed(&secret.mnemonic, &secret.bip39_passphrase)?;
    Ok((ks, seed))
}

async fn rpc_post(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> anyhow::Result<Value> {
    let body = json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1
    });
    let resp: Value = client
        .post(url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("RPC request to {url} failed"))?
        .json()
        .await
        .context("invalid JSON-RPC response")?;
    if let Some(err) = resp.get("error") {
        bail!("JSON-RPC error from {method}: {err}");
    }
    Ok(resp["result"].clone())
}

async fn scan_wallet_utxos(
    client: &reqwest::Client,
    node_rpc: &str,
    ks: &EncryptedKeystore,
    seed: &[u8; 64],
    scan_gap: u32,
) -> anyhow::Result<(u64, Vec<WalletUtxo>)> {
    let info_val = rpc_post(client, node_rpc, METHOD_GET_CHAIN_INFO, json!({})).await?;
    let info: RpcChainInfo = serde_json::from_value(info_val)?;
    let master = ExtendedKey::master_from_seed(seed)?;

    let mut paths: Vec<Vec<u32>> = Vec::new();
    let recv_limit = ks.next_receive_index.saturating_add(scan_gap);
    for idx in 0..recv_limit {
        paths.push(receive_path(0, idx).to_vec());
    }
    let chg_limit = ks.next_change_index.saturating_add(scan_gap.min(10));
    for idx in 0..chg_limit {
        paths.push(change_path(0, idx).to_vec());
    }

    let mut utxos = Vec::new();
    for path in paths {
        let derived = master.derive_path(&path)?;
        let commit = p2tr_key_path_commitment(&derived.public_key(), None);
        let commit_hex = hex::encode(commit.0);
        let items_val = rpc_post(
            client,
            node_rpc,
            METHOD_GET_UTXOS_BY_SCRIPT,
            json!({ "script_commitment": commit_hex }),
        )
        .await?;
        let items: Vec<RpcUtxoItem> = serde_json::from_value(items_val)?;
        for item in items {
            let txid = item.txid.parse::<Hash256>()?;
            utxos.push(WalletUtxo {
                outpoint: OutPoint {
                    txid,
                    vout: item.vout,
                },
                output: TxOut {
                    value: Amount::from_nexa(item.value_nexa),
                    script_commitment: commit,
                    assets: Vec::new(),
                    datum_hash: None,
                },
                height: item.height,
                is_coinbase: item.is_coinbase,
                derivation_path: path.clone(),
            });
        }
    }

    Ok((info.height, utxos))
}

fn build_psbt_for_spend(
    ks: &mut EncryptedKeystore,
    seed: &[u8; 64],
    utxos: &[WalletUtxo],
    chain_height: u64,
    to_addr_str: &str,
    amount_nexa: u64,
    fee_rate: u64,
) -> anyhow::Result<Psbt> {
    let to_addr = Address::decode(to_addr_str)?;
    if to_addr.network != ks.network {
        bail!(
            "destination address network ({}) mismatches wallet network ({})",
            to_addr.network,
            ks.network
        );
    }

    let sel = select_coins(
        utxos,
        amount_nexa,
        fee_rate,
        chain_height,
        DEFAULT_COINBASE_MATURITY,
    )?;
    let mut outputs = vec![TxOut {
        value: Amount::from_nexa(amount_nexa),
        script_commitment: to_addr.commitment,
        assets: Vec::new(),
        datum_hash: None,
    }];

    if sel.change_nexa > 0 {
        let change_idx = ks.next_change_index;
        ks.next_change_index = ks.next_change_index.saturating_add(1);
        let change_addr = ExtendedKey::master_from_seed(seed)?
            .derive_path(&change_path(0, change_idx))?
            .to_p2tr_address(ks.network);
        outputs.push(TxOut {
            value: Amount::from_nexa(sel.change_nexa),
            script_commitment: change_addr.commitment,
            assets: Vec::new(),
            datum_hash: None,
        });
    }

    let tx_inputs: Vec<TxIn> = sel
        .selected
        .iter()
        .map(|u| TxIn {
            prevout: u.outpoint,
            sequence: u32::MAX,
        })
        .collect();
    let psbt_inputs: Vec<PsbtInput> = sel
        .selected
        .iter()
        .map(|u| PsbtInput {
            spent_output: u.output.clone(),
            derivation_path: Some(u.derivation_path.clone()),
            sighash_type: SighashType::All,
            partial_witness: None,
        })
        .collect();

    let tx = Transaction {
        version: 1,
        inputs: tx_inputs,
        outputs,
        lock_time: 0,
        witnesses: Vec::new(),
    };
    Ok(Psbt::new(tx, psbt_inputs)?)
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
    match &cli.command {
        Command::Init { bip39_passphrase } => {
            if cli.wallet.exists() {
                bail!("keystore already exists at {}", cli.wallet.display());
            }
            let pass = require_passphrase(&cli)?;
            let mnemonic = generate_mnemonic_24()?;
            let secret = KeystoreSecret {
                mnemonic: mnemonic.clone(),
                bip39_passphrase: bip39_passphrase.clone(),
            };
            let ks = EncryptedKeystore::create(cli.network, &secret, &pass, KdfParams::standard())?;
            ks.save_to_file(&cli.wallet)?;
            let seed = mnemonic_to_seed(&mnemonic, bip39_passphrase)?;
            let addr0 = ExtendedKey::master_from_seed(&seed)?
                .derive_path(&receive_path(0, 0))?
                .to_p2tr_address(cli.network);
            println!("Initialized keystore: {}", cli.wallet.display());
            println!("Primary Address [0] : {addr0}");
            println!("24-Word Mnemonic    : {mnemonic}");
        }
        Command::Restore {
            mnemonic,
            bip39_passphrase,
        } => {
            let pass = require_passphrase(&cli)?;
            let seed = mnemonic_to_seed(mnemonic, bip39_passphrase)?;
            let secret = KeystoreSecret {
                mnemonic: mnemonic.clone(),
                bip39_passphrase: bip39_passphrase.clone(),
            };
            let ks = EncryptedKeystore::create(cli.network, &secret, &pass, KdfParams::standard())?;
            ks.save_to_file(&cli.wallet)?;
            let addr0 = ExtendedKey::master_from_seed(&seed)?
                .derive_path(&receive_path(0, 0))?
                .to_p2tr_address(cli.network);
            println!("Restored keystore   : {}", cli.wallet.display());
            println!("Primary Address [0] : {addr0}");
        }
        Command::Address { change, index } => {
            let (mut ks, seed) = unlock_keystore_and_seed(&cli)?;
            let idx = match index {
                Some(explicit) => *explicit,
                None if *change => {
                    let cur = ks.next_change_index;
                    ks.next_change_index = cur.saturating_add(1);
                    ks.save_to_file(&cli.wallet)?;
                    cur
                }
                None => {
                    let cur = ks.next_receive_index;
                    ks.next_receive_index = cur.saturating_add(1);
                    ks.save_to_file(&cli.wallet)?;
                    cur
                }
            };
            let path = if *change {
                change_path(0, idx)
            } else {
                receive_path(0, idx)
            };
            let addr = ExtendedKey::master_from_seed(&seed)?
                .derive_path(&path)?
                .to_p2tr_address(ks.network);
            println!("{addr}");
        }
        Command::Balance { scan_gap } => handle_balance(&cli, *scan_gap).await?,
        Command::Send {
            to,
            amount_nexa,
            fee_rate,
            scan_gap,
        } => handle_send(&cli, to, *amount_nexa, *fee_rate, *scan_gap).await?,
        Command::Psbt { command } => handle_psbt(&cli, command).await?,
        Command::PlotNft { command } => handle_plot_nft(&cli, command)?,
        Command::Tui { scan_gap } => handle_tui(&cli, *scan_gap).await?,
    }
    Ok(())
}

async fn handle_balance(cli: &Cli, scan_gap: u32) -> anyhow::Result<()> {
    let (ks, seed) = unlock_keystore_and_seed(cli)?;
    let client = reqwest::Client::new();
    let (height, utxos) = scan_wallet_utxos(&client, &cli.node_rpc, &ks, &seed, scan_gap).await?;
    let total: u64 = utxos.iter().map(|u| u.output.value.as_nexa()).sum();
    let mature: u64 = utxos
        .iter()
        .filter(|u| !u.is_coinbase || height.saturating_sub(u.height) >= DEFAULT_COINBASE_MATURITY)
        .map(|u| u.output.value.as_nexa())
        .sum();
    println!(
        "network={} height={} spendable={} ({} nexa) total={} ({} nexa) utxos={}",
        ks.network,
        height,
        Amount::from_nexa(mature),
        mature,
        Amount::from_nexa(total),
        total,
        utxos.len()
    );
    Ok(())
}

async fn handle_send(
    cli: &Cli,
    to: &str,
    amount_nexa: u64,
    fee_rate: u64,
    scan_gap: u32,
) -> anyhow::Result<()> {
    let (mut ks, seed) = unlock_keystore_and_seed(cli)?;
    let client = reqwest::Client::new();
    let (height, utxos) = scan_wallet_utxos(&client, &cli.node_rpc, &ks, &seed, scan_gap).await?;
    let mut psbt = build_psbt_for_spend(&mut ks, &seed, &utxos, height, to, amount_nexa, fee_rate)?;
    let signed_inputs = psbt.sign_with_seed(&seed)?;
    if signed_inputs != psbt.inputs.len() {
        bail!(
            "failed to sign all inputs ({signed_inputs}/{})",
            psbt.inputs.len()
        );
    }
    let finalized = psbt.finalize(height, 0)?;
    ks.save_to_file(&cli.wallet)?;
    let raw_hex = hex::encode(finalized.encode_to_vec());
    let res = rpc_post(
        &client,
        &cli.node_rpc,
        METHOD_SEND_RAW_TX,
        json!({ "hex": raw_hex }),
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn handle_psbt(cli: &Cli, command: &PsbtCommand) -> anyhow::Result<()> {
    match command {
        PsbtCommand::Create {
            to,
            amount_nexa,
            fee_rate,
        } => {
            let (mut ks, seed) = unlock_keystore_and_seed(cli)?;
            let client = reqwest::Client::new();
            let (height, utxos) = scan_wallet_utxos(&client, &cli.node_rpc, &ks, &seed, 20).await?;
            let psbt =
                build_psbt_for_spend(&mut ks, &seed, &utxos, height, to, *amount_nexa, *fee_rate)?;
            ks.save_to_file(&cli.wallet)?;
            println!("{}", psbt.to_hex());
        }
        PsbtCommand::Sign { psbt: psbt_hex } => {
            let (_ks, seed) = unlock_keystore_and_seed(cli)?;
            let mut psbt = Psbt::from_hex(psbt_hex)?;
            let count = psbt.sign_with_seed(&seed)?;
            eprintln!("Signed {count} input(s)");
            println!("{}", psbt.to_hex());
        }
        PsbtCommand::Combine { first, second } => {
            let mut a = Psbt::from_hex(first)?;
            let b = Psbt::from_hex(second)?;
            a.combine(&b)?;
            println!("{}", a.to_hex());
        }
        PsbtCommand::Finalize {
            psbt: psbt_hex,
            broadcast,
        } => {
            let psbt = Psbt::from_hex(psbt_hex)?;
            let finalized = psbt.finalize(0, 0)?;
            let raw_hex = hex::encode(finalized.encode_to_vec());
            if *broadcast {
                let client = reqwest::Client::new();
                let res = rpc_post(
                    &client,
                    &cli.node_rpc,
                    METHOD_SEND_RAW_TX,
                    json!({ "hex": raw_hex }),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{raw_hex}");
            }
        }
        PsbtCommand::Inspect { psbt: psbt_hex } => {
            let psbt = Psbt::from_hex(psbt_hex)?;
            println!("{}", serde_json::to_string_pretty(&psbt)?);
        }
    }
    Ok(())
}

fn handle_plot_nft(cli: &Cli, command: &PlotNftCommand) -> anyhow::Result<()> {
    match command {
        PlotNftCommand::Create {
            label,
            pool_address,
        } => {
            let (mut ks, seed) = unlock_keystore_and_seed(cli)?;
            let pool_commit = match pool_address {
                Some(addr_str) => Some(Address::decode(addr_str)?.commitment),
                None => None,
            };
            let idx = u32::try_from(ks.plot_nfts.len()).context("plot_nfts overflow")?;
            let record = create_plot_nft_record(&seed, idx, label.clone(), pool_commit)?;
            let json_out = serde_json::to_string_pretty(&record)?;
            ks.plot_nfts.push(record);
            ks.save_to_file(&cli.wallet)?;
            println!("{json_out}");
        }
        PlotNftCommand::List => {
            let ks = EncryptedKeystore::load_from_file(&cli.wallet)?;
            println!("{}", serde_json::to_string_pretty(&ks.plot_nfts)?);
        }
        PlotNftCommand::ExportKey { index } => {
            let (_ks, seed) = unlock_keystore_and_seed(cli)?;
            let key = ExtendedKey::master_from_seed(&seed)?.derive_path(&plot_path(0, *index))?;
            println!("{}", hex::encode(key.key_bytes()));
        }
    }
    Ok(())
}

async fn handle_tui(cli: &Cli, scan_gap: u32) -> anyhow::Result<()> {
    let (ks, seed) = unlock_keystore_and_seed(cli)?;
    let addr0 = ExtendedKey::master_from_seed(&seed)?
        .derive_path(&receive_path(0, 0))?
        .to_p2tr_address(ks.network);
    let client = reqwest::Client::new();

    let (chain_height, peer_count, spendable_nexa, total_nexa, utxo_count, status_msg) =
        match rpc_post(&client, &cli.node_rpc, METHOD_GET_CHAIN_INFO, json!({})).await {
            Ok(info_val) => {
                let info: RpcChainInfo = serde_json::from_value(info_val)?;
                match scan_wallet_utxos(&client, &cli.node_rpc, &ks, &seed, scan_gap).await {
                    Ok((height, utxos)) => {
                        let total: u64 = utxos.iter().map(|u| u.output.value.as_nexa()).sum();
                        let spendable: u64 = utxos
                            .iter()
                            .filter(|u| {
                                !u.is_coinbase
                                    || height.saturating_sub(u.height) >= DEFAULT_COINBASE_MATURITY
                            })
                            .map(|u| u.output.value.as_nexa())
                            .sum();
                        (
                            Some(info.height),
                            Some(info.peer_count),
                            spendable,
                            total,
                            utxos.len(),
                            format!("Connected to {}", cli.node_rpc),
                        )
                    }
                    Err(err) => (
                        Some(info.height),
                        Some(info.peer_count),
                        0,
                        0,
                        0,
                        format!("UTXO scan error: {err}"),
                    ),
                }
            }
            Err(_) => (
                None,
                None,
                0,
                0,
                0,
                format!("Offline (cannot reach {})", cli.node_rpc),
            ),
        };

    let state = WalletDashboardState {
        network: ks.network,
        chain_height,
        peer_count,
        receive_address: addr0.to_string(),
        spendable_nexa,
        total_nexa,
        utxo_count,
        plot_nft_count: ks.plot_nfts.len(),
        status_msg,
    };
    run_tui(&state).context("failed to launch TUI")
}
