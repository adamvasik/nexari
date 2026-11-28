#![forbid(unsafe_code)]
//! `nexarid` — Nexari v2 full node daemon.

use anyhow::Context;
use clap::Parser;
use nexari_consensus::{BlockAcceptStatus, ChainConfig, ChainManager, build_network_genesis};
use nexari_mempool::{MempoolConfig, TxMempool};
use nexari_p2p::{
    CompactBlock, MAX_BLOCKS_PER_MSG, MAX_HEADERS_PER_MSG, P2pCommand, P2pConfig, P2pEvent,
    P2pHandle, P2pNode, PeerId, SyncRequest, SyncResponse,
};
use nexari_primitives::{Block, Hash256, Network};
use nexari_rpc::{
    NodeBroadcast, NodeEvent, NodeRpcState, RpcConfig, RpcMetrics, SharedNodeContext,
    start_rpc_server,
};
use nexari_storage::{ChainStore, RedbStore};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{RwLock, broadcast, mpsc};
use tracing::{debug, info, warn};

#[derive(Debug, Parser)]
#[command(name = "nexarid", version, about = "Nexari v2 full node daemon")]
struct Args {
    /// Optional TOML configuration file path.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Target network (`mainnet`, `testnet`, `devnet`, `regtest`).
    #[arg(long)]
    network: Option<Network>,
    /// Directory for chain database and node state.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Override P2P listening port.
    #[arg(long)]
    p2p_port: Option<u16>,
    /// Override P2P listening multiaddr.
    #[arg(long)]
    p2p_listen: Option<String>,
    /// Bootstrap peer multiaddress (repeatable).
    #[arg(long = "bootstrap-peer")]
    bootstrap_peers: Vec<String>,
    /// Override JSON-RPC listening port.
    #[arg(long)]
    rpc_port: Option<u16>,
    /// Disable Prometheus `/metrics` endpoint.
    #[arg(long, default_value_t = false)]
    no_metrics: bool,
}

#[derive(Debug, Default, Deserialize)]
struct TomlNodeConfig {
    network: Option<Network>,
    data_dir: Option<PathBuf>,
    p2p_port: Option<u16>,
    p2p_listen: Option<String>,
    bootstrap_peers: Option<Vec<String>>,
    rpc_bind: Option<String>,
    rpc_port: Option<u16>,
    enable_metrics: Option<bool>,
}

struct ResolvedConfig {
    network: Network,
    data_dir: PathBuf,
    p2p: P2pConfig,
    rpc: RpcConfig,
}

fn resolve_config(args: &Args) -> anyhow::Result<ResolvedConfig> {
    let file_cfg = if let Some(path) = &args.config {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read TOML config {}", path.display()))?;
        toml::from_str::<TomlNodeConfig>(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?
    } else {
        TomlNodeConfig::default()
    };

    let network = args
        .network
        .or(file_cfg.network)
        .unwrap_or(Network::Mainnet);
    let data_dir = args
        .data_dir
        .clone()
        .or(file_cfg.data_dir)
        .unwrap_or_else(|| PathBuf::from("./data"));

    let mut p2p = P2pConfig::for_network(network);
    if let Some(peers) = file_cfg.bootstrap_peers {
        p2p.bootstrap_peers = peers;
    }
    if !args.bootstrap_peers.is_empty() {
        p2p.bootstrap_peers.extend(args.bootstrap_peers.clone());
    }
    if let Some(port) = args.p2p_port.or(file_cfg.p2p_port) {
        p2p.listen_port = port;
        p2p.listen_addr = format!("/ip4/0.0.0.0/tcp/{port}");
    }
    if let Some(listen) = args.p2p_listen.clone().or(file_cfg.p2p_listen) {
        p2p.listen_addr = listen;
    }

    let mut rpc = RpcConfig::for_network(network);
    if let Some(bind) = file_cfg.rpc_bind {
        rpc.bind_addr = bind;
    }
    if let Some(port) = args.rpc_port.or(file_cfg.rpc_port) {
        rpc.bind_addr = format!("127.0.0.1:{port}");
    }
    if args.no_metrics {
        rpc.enable_metrics = false;
    } else if let Some(enabled) = file_cfg.enable_metrics {
        rpc.enable_metrics = enabled;
    }

    Ok(ResolvedConfig {
        network,
        data_dir,
        p2p,
        rpc,
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn build_chain_locator(store: &RedbStore) -> Vec<Hash256> {
    let Ok(Some((tip_height, _))) = store.tip() else {
        return Vec::new();
    };
    let mut locator = Vec::new();
    let mut step = 1u64;
    let mut height = tip_height;
    loop {
        if let Ok(Some(hash)) = store.get_block_hash_by_height(height) {
            locator.push(hash);
        }
        if height == 0 || locator.len() >= 32 {
            break;
        }
        height = height.saturating_sub(step);
        if locator.len() >= 10 {
            step = step.saturating_mul(2);
        }
    }
    locator
}

fn collect_headers_for_locator(
    store: &RedbStore,
    locator: &[Hash256],
    stop_hash: Hash256,
) -> Vec<nexari_primitives::BlockHeader> {
    let start_height = locator
        .iter()
        .find_map(|h| {
            store
                .get_block_index(h)
                .ok()
                .flatten()
                .filter(|idx| idx.is_on_main_chain)
                .map(|idx| idx.height + 1)
        })
        .unwrap_or(0);

    let Ok(Some((tip_height, _))) = store.tip() else {
        return Vec::new();
    };

    let mut headers = Vec::new();
    for h in start_height..=tip_height {
        if headers.len() >= MAX_HEADERS_PER_MSG {
            break;
        }
        let Ok(Some(hash)) = store.get_block_hash_by_height(h) else {
            break;
        };
        let Ok(Some(idx)) = store.get_block_index(&hash) else {
            break;
        };
        headers.push(idx.header);
        if stop_hash != Hash256::ZERO && hash == stop_hash {
            break;
        }
    }
    headers
}

#[derive(Default)]
struct RelayState {
    pending_compact: HashMap<Hash256, CompactBlock>,
    requested_blocks: HashSet<Hash256>,
    salt_counter: u64,
}

impl RelayState {
    fn next_salt(&mut self) -> [u8; 16] {
        self.salt_counter = self.salt_counter.wrapping_add(1);
        let mut salt = [0u8; 16];
        salt[..8].copy_from_slice(&self.salt_counter.to_le_bytes());
        salt[8..].copy_from_slice(&now_unix_secs().to_le_bytes());
        salt
    }
}

async fn apply_network_block(
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    from_peer: Option<PeerId>,
    block: Block,
    relay_compact_if_new: Option<[u8; 16]>,
) {
    let hash = block.hash();
    let height = block.header.height;
    let outcome = {
        let mut guard = context.write().await;
        match guard.chain.process_block(block.clone()) {
            Ok(status) => {
                if matches!(
                    status,
                    BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized
                ) {
                    guard.mempool.on_block_connected(&block);
                    guard.latest_vdf = None;
                    if let Some(path) = &guard.mempool_path {
                        let _ = guard.mempool.save_to_file(path);
                    }
                }
                Ok(status)
            }
            Err(err) => Err(err),
        }
    };

    match outcome {
        Ok(status @ (BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized)) => {
            info!(height, %hash, ?status, "accepted network block");
            let _ = events_tx.send(NodeEvent::NewBlock {
                height,
                hash: hex::encode(hash.0),
            });
            if let Some(salt) = relay_compact_if_new {
                let compact = CompactBlock::from_block(&block, salt);
                let _ = p2p.broadcast_compact_block(compact).await;
            }
        }
        Ok(BlockAcceptStatus::StoredOnSideChain | BlockAcceptStatus::AlreadyKnown) => {
            debug!(height, %hash, "block already known or stored on side chain");
        }
        Err(nexari_consensus::ConsensusError::OrphanBlock(_)) => {
            if let Some(peer) = from_peer {
                let locator = {
                    let guard = context.read().await;
                    build_chain_locator(guard.chain.store())
                };
                let _ = p2p
                    .send(P2pCommand::SendSyncRequest {
                        peer,
                        request: SyncRequest::GetHeaders {
                            locator,
                            stop_hash: Hash256::ZERO,
                        },
                    })
                    .await;
            }
        }
        Err(err) => {
            warn!(height, %hash, %err, "rejected invalid network block");
            if let Some(peer) = from_peer {
                let _ = p2p
                    .send(P2pCommand::AdjustPeerScore { peer, delta: -40 })
                    .await;
            }
        }
    }
}

async fn handle_gossip_tx(
    from: PeerId,
    tx: nexari_primitives::Transaction,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
) {
    let txid = tx.txid();
    let result = {
        let mut guard = context.write().await;
        if guard.mempool.get(&txid).is_some() {
            return;
        }
        let next_height = guard
            .chain
            .store()
            .tip()
            .ok()
            .flatten()
            .map_or(1, |(h, _)| h + 1);
        let g = &mut *guard;
        let res = g
            .mempool
            .add_transaction(tx, g.chain.store(), next_height, now_unix_secs());
        if res.is_ok()
            && let Some(path) = &g.mempool_path
        {
            let _ = g.mempool.save_to_file(path);
        }
        res
    };
    match result {
        Ok(_) => {
            let _ = events_tx.send(NodeEvent::NewTransaction {
                txid: hex::encode(txid.0),
            });
        }
        Err(err) => {
            debug!(%from, %txid, %err, "rejected gossiped tx");
            let _ = p2p
                .send(P2pCommand::AdjustPeerScore {
                    peer: from,
                    delta: -10,
                })
                .await;
        }
    }
}

async fn handle_compact_block(
    from: PeerId,
    compact_block: CompactBlock,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    relay: &mut RelayState,
) {
    let block_hash = compact_block.header.hash();
    let recon = {
        let guard = context.read().await;
        if guard
            .chain
            .store()
            .get_block_index(&block_hash)
            .ok()
            .flatten()
            .is_some()
        {
            return;
        }
        compact_block.reconstruct(guard.mempool.all_transactions())
    };
    match recon {
        Ok(block) => {
            let salt = relay.next_salt();
            apply_network_block(context, events_tx, p2p, Some(from), block, Some(salt)).await;
        }
        Err(missing_indices) => {
            relay.pending_compact.insert(block_hash, compact_block);
            let _ = p2p
                .send(P2pCommand::SendSyncRequest {
                    peer: from,
                    request: SyncRequest::GetBlockTxn {
                        block_hash,
                        indices: missing_indices,
                    },
                })
                .await;
        }
    }
}

async fn handle_sync_request(
    request: SyncRequest,
    channel: nexari_p2p::ResponseChannel<SyncResponse>,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    p2p: &P2pHandle,
) {
    let response = {
        let guard = context.read().await;
        let store = guard.chain.store();
        match request {
            SyncRequest::GetHeaders { locator, stop_hash } => {
                SyncResponse::Headers(collect_headers_for_locator(store, &locator, stop_hash))
            }
            SyncRequest::GetBlocks { hashes } => {
                let blocks = hashes
                    .into_iter()
                    .take(MAX_BLOCKS_PER_MSG)
                    .filter_map(|h| store.get_block(&h).ok().flatten())
                    .collect();
                SyncResponse::Blocks(blocks)
            }
            SyncRequest::GetBlockTxn {
                block_hash,
                indices,
            } => {
                let txs = store
                    .get_block(&block_hash)
                    .ok()
                    .flatten()
                    .map(|blk| {
                        indices
                            .into_iter()
                            .filter_map(|idx| blk.transactions.get(idx as usize).cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                SyncResponse::BlockTxn { block_hash, txs }
            }
        }
    };
    let _ = p2p
        .send(P2pCommand::SendSyncResponse { channel, response })
        .await;
}

async fn handle_sync_response(
    peer: PeerId,
    response: SyncResponse,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    relay: &mut RelayState,
) {
    match response {
        SyncResponse::Headers(headers) => {
            let to_fetch: Vec<Hash256> = {
                let guard = context.read().await;
                let store = guard.chain.store();
                headers
                    .iter()
                    .map(nexari_primitives::BlockHeader::hash)
                    .filter(|h| {
                        store.get_block_index(h).ok().flatten().is_none()
                            && relay.requested_blocks.insert(*h)
                    })
                    .take(MAX_BLOCKS_PER_MSG)
                    .collect()
            };
            if !to_fetch.is_empty() {
                let _ = p2p
                    .send(P2pCommand::SendSyncRequest {
                        peer,
                        request: SyncRequest::GetBlocks { hashes: to_fetch },
                    })
                    .await;
            }
        }
        SyncResponse::Blocks(blocks) => {
            for blk in blocks {
                relay.requested_blocks.remove(&blk.hash());
                apply_network_block(context, events_tx, p2p, Some(peer), blk, None).await;
            }
        }
        SyncResponse::BlockTxn { block_hash, txs } => {
            let Some(compact) = relay.pending_compact.remove(&block_hash) else {
                return;
            };
            let recon = {
                let guard = context.read().await;
                let combined = guard.mempool.all_transactions().chain(txs.iter());
                compact.reconstruct(combined)
            };
            match recon {
                Ok(block) => {
                    let salt = relay.next_salt();
                    apply_network_block(context, events_tx, p2p, Some(peer), block, Some(salt))
                        .await;
                }
                Err(_) => {
                    let _ = p2p
                        .send(P2pCommand::SendSyncRequest {
                            peer,
                            request: SyncRequest::GetBlocks {
                                hashes: vec![block_hash],
                            },
                        })
                        .await;
                }
            }
        }
    }
}

async fn handle_p2p_event(
    ev: P2pEvent,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    relay: &mut RelayState,
) {
    match ev {
        P2pEvent::Listening(addr) => {
            info!(%addr, "P2P swarm listening");
        }
        P2pEvent::PeerConnected(peer) => {
            let locator = {
                let mut guard = context.write().await;
                guard.peer_count += 1;
                build_chain_locator(guard.chain.store())
            };
            info!(%peer, "peer connected");
            let _ = p2p
                .send(P2pCommand::SendSyncRequest {
                    peer,
                    request: SyncRequest::GetHeaders {
                        locator,
                        stop_hash: Hash256::ZERO,
                    },
                })
                .await;
        }
        P2pEvent::PeerDisconnected(peer) => {
            let mut guard = context.write().await;
            guard.peer_count = guard.peer_count.saturating_sub(1);
            info!(%peer, "peer disconnected");
        }
        P2pEvent::TransactionReceived { from, tx } => {
            handle_gossip_tx(from, tx, context, events_tx, p2p).await;
        }
        P2pEvent::CompactBlockReceived {
            from,
            compact_block,
        } => {
            handle_compact_block(from, *compact_block, context, events_tx, p2p, relay).await;
        }
        P2pEvent::SyncRequestReceived {
            request, channel, ..
        } => {
            handle_sync_request(request, channel, context, p2p).await;
        }
        P2pEvent::SyncResponseReceived { peer, response, .. } => {
            handle_sync_response(peer, response, context, events_tx, p2p, relay).await;
        }
    }
}

fn init_node_context(
    cfg: &ResolvedConfig,
) -> anyhow::Result<(Arc<RwLock<SharedNodeContext<RedbStore>>>, PathBuf)> {
    let params = cfg.network.params();
    fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("failed to create data_dir {}", cfg.data_dir.display()))?;
    let db_path = cfg.data_dir.join("chain.redb");
    let mempool_path = cfg.data_dir.join("mempool.dat");

    let store = RedbStore::open(&db_path)?;
    let chain = ChainManager::new(store, ChainConfig::new(params));
    if chain.store().tip()?.is_none() {
        let genesis = build_network_genesis(&params);
        let gen_hash = genesis.hash();
        chain.process_block(genesis)?;
        info!(network = %cfg.network, %gen_hash, "initialized deterministic genesis block");
    }

    let next_height = chain.store().tip()?.map_or(1, |(h, _)| h + 1);
    let mempool = if mempool_path.exists() {
        match TxMempool::load_from_file(
            &mempool_path,
            MempoolConfig::default(),
            chain.store(),
            next_height,
            now_unix_secs(),
        ) {
            Ok(pool) => {
                info!(loaded = pool.len(), path = %mempool_path.display(), "restored mempool from disk");
                pool
            }
            Err(err) => {
                warn!(%err, "failed to load mempool.dat, starting with empty mempool");
                TxMempool::new(MempoolConfig::default())
            }
        }
    } else {
        TxMempool::new(MempoolConfig::default())
    };

    let ctx = Arc::new(RwLock::new(SharedNodeContext {
        chain,
        mempool,
        latest_vdf: None,
        peer_count: 0,
        mempool_path: Some(mempool_path.clone()),
    }));
    Ok((ctx, mempool_path))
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
    let cfg = resolve_config(&args)?;
    let (context, mempool_path) = init_node_context(&cfg)?;

    let (events_tx, _) = broadcast::channel(256);
    let (p2p_broadcast_tx, mut p2p_broadcast_rx) = mpsc::unbounded_channel::<NodeBroadcast>();
    let metrics = Arc::new(RpcMetrics::default());

    let rpc_state = NodeRpcState {
        context: Arc::clone(&context),
        events_tx: events_tx.clone(),
        p2p_broadcast_tx: Some(p2p_broadcast_tx),
        metrics,
        enable_metrics: cfg.rpc.enable_metrics,
    };

    let rpc_handle = start_rpc_server(&cfg.rpc, rpc_state).await?;
    let mut p2p = P2pNode::spawn(&cfg.p2p, None)?;
    let mut relay = RelayState::default();

    info!(
        network = %cfg.network,
        peer_id = %p2p.local_peer_id(),
        rpc_addr = %rpc_handle.local_addr,
        data_dir = %cfg.data_dir.display(),
        "nexarid node started"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("nexarid received shutdown signal");
                break;
            }
            Some(outbound) = p2p_broadcast_rx.recv() => {
                match outbound {
                    NodeBroadcast::Block(blk) => {
                        let compact = CompactBlock::from_block(&blk, relay.next_salt());
                        let _ = p2p.broadcast_compact_block(compact).await;
                    }
                    NodeBroadcast::Transaction(tx) => {
                        let _ = p2p.broadcast_transaction(tx).await;
                    }
                }
            }
            Some(ev) = p2p.next_event() => {
                handle_p2p_event(ev, &context, &events_tx, &p2p, &mut relay).await;
            }
        }
    }

    {
        let guard = context.read().await;
        if let Err(err) = guard.mempool.save_to_file(&mempool_path) {
            warn!(%err, "failed to persist mempool.dat during shutdown");
        }
    }
    let _ = p2p.shutdown().await;
    rpc_handle.task.abort();
    Ok(())
}
