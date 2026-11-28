//! One-command local multi-node Regtest devnet launcher (`nexari-cli devnet up`).

use anyhow::{Context, bail};
use nexari_consensus::{
    BlockAcceptStatus, ChainConfig, ChainManager, block_subsidy, build_network_genesis,
};
use nexari_crypto::{ClassGroupVdf, SecretKey, merkle_root};
use nexari_mempool::{MempoolConfig, TxMempool};
use nexari_p2p::{
    CompactBlock, MAX_BLOCKS_PER_MSG, MAX_HEADERS_PER_MSG, P2pCommand, P2pConfig, P2pEvent,
    P2pHandle, P2pNode, PeerId, SyncRequest, SyncResponse,
};
use nexari_poc::{PlotFile, PlotId, derive_generation_signature, write_plot_file};
use nexari_primitives::{
    Block, BlockHeader, Hash256, Network, Transaction, TxOut, VdfProofPayload,
};
use nexari_rpc::{
    NodeBroadcast, NodeEvent, NodeRpcState, RpcConfig, RpcMetrics, SharedNodeContext,
    start_rpc_server,
};
use nexari_script::p2tr_key_path_commitment;
use nexari_storage::{ChainStore, RedbStore};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, broadcast, mpsc};
use tracing::{debug, info};

struct DevnetNode {
    context: Arc<RwLock<SharedNodeContext<RedbStore>>>,
    p2p_cmd: mpsc::Sender<P2pCommand>,
    rpc_addr: std::net::SocketAddr,
    rpc_task: tokio::task::JoinHandle<()>,
    relay_task: tokio::task::JoinHandle<()>,
}

fn collect_headers(store: &RedbStore, locator: &[Hash256], stop_hash: Hash256) -> Vec<BlockHeader> {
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
    let Ok(Some((tip_h, _))) = store.tip() else {
        return Vec::new();
    };
    let mut headers = Vec::new();
    for h in start_height..=tip_h {
        if headers.len() >= MAX_HEADERS_PER_MSG {
            break;
        }
        if let Ok(Some(hash)) = store.get_block_hash_by_height(h)
            && let Ok(Some(idx)) = store.get_block_index(&hash)
        {
            headers.push(idx.header);
            if stop_hash != Hash256::ZERO && hash == stop_hash {
                break;
            }
        }
    }
    headers
}

fn build_locator(store: &RedbStore) -> Vec<Hash256> {
    let Ok(Some((tip_h, _))) = store.tip() else {
        return Vec::new();
    };
    let mut loc = Vec::new();
    let mut h = tip_h;
    loop {
        if let Ok(Some(hash)) = store.get_block_hash_by_height(h) {
            loc.push(hash);
        }
        if h == 0 || loc.len() >= 16 {
            break;
        }
        h = h.saturating_sub(1);
    }
    loc
}

async fn apply_block_and_relay(
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    from: Option<PeerId>,
    block: Block,
    salt: Option<[u8; 16]>,
) {
    let hash = block.hash();
    let height = block.header.height;
    let res = {
        let mut guard = context.write().await;
        match guard.chain.process_block(block.clone()) {
            Ok(st) => {
                if matches!(
                    st,
                    BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized
                ) {
                    guard.mempool.on_block_connected(&block);
                    guard.latest_vdf = None;
                }
                Ok(st)
            }
            Err(e) => Err(e),
        }
    };
    match res {
        Ok(BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized) => {
            let _ = events_tx.send(NodeEvent::NewBlock {
                height,
                hash: hex::encode(hash.0),
            });
            if let Some(s) = salt {
                let _ = p2p
                    .broadcast_compact_block(CompactBlock::from_block(&block, s))
                    .await;
            }
        }
        Err(nexari_consensus::ConsensusError::OrphanBlock(_)) if from.is_some() => {
            let loc = build_locator(context.read().await.chain.store());
            let _ = p2p
                .send(P2pCommand::SendSyncRequest {
                    peer: from.expect("checked"),
                    request: SyncRequest::GetHeaders {
                        locator: loc,
                        stop_hash: Hash256::ZERO,
                    },
                })
                .await;
        }
        Err(e) => {
            debug!(height, %hash, %e, "devnet node ignored block");
        }
        _ => {}
    }
}

#[derive(Default)]
struct DevnetRelayState {
    first_listen_tx: Option<tokio::sync::oneshot::Sender<String>>,
    pending_compact: HashMap<Hash256, CompactBlock>,
    requested: HashSet<Hash256>,
    salt_seq: u64,
}

impl DevnetRelayState {
    fn next_salt(&mut self) -> [u8; 16] {
        self.salt_seq = self.salt_seq.wrapping_add(1);
        let mut salt = [0u8; 16];
        salt[..8].copy_from_slice(&self.salt_seq.to_le_bytes());
        salt
    }
}

async fn respond_sync_request(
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
                SyncResponse::Headers(collect_headers(store, &locator, stop_hash))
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
                    .map(|b| {
                        indices
                            .into_iter()
                            .filter_map(|i| b.transactions.get(i as usize).cloned())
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

async fn handle_sync_response_devnet(
    peer: PeerId,
    response: SyncResponse,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    relay: &mut DevnetRelayState,
) {
    match response {
        SyncResponse::Headers(headers) => {
            let hashes: Vec<Hash256> = {
                let guard = context.read().await;
                let store = guard.chain.store();
                headers
                    .iter()
                    .map(BlockHeader::hash)
                    .filter(|h| {
                        store.get_block_index(h).ok().flatten().is_none()
                            && relay.requested.insert(*h)
                    })
                    .take(MAX_BLOCKS_PER_MSG)
                    .collect()
            };
            if !hashes.is_empty() {
                let _ = p2p
                    .send(P2pCommand::SendSyncRequest {
                        peer,
                        request: SyncRequest::GetBlocks { hashes },
                    })
                    .await;
            }
        }
        SyncResponse::Blocks(blocks) => {
            for blk in blocks {
                relay.requested.remove(&blk.hash());
                apply_block_and_relay(context, events_tx, p2p, Some(peer), blk, None).await;
            }
        }
        SyncResponse::BlockTxn { block_hash, txs } => {
            if let Some(cb) = relay.pending_compact.remove(&block_hash)
                && let Ok(blk) = {
                    let guard = context.read().await;
                    cb.reconstruct(guard.mempool.all_transactions().chain(txs.iter()))
                }
            {
                apply_block_and_relay(context, events_tx, p2p, Some(peer), blk, None).await;
            }
        }
    }
}

async fn handle_devnet_p2p_event(
    ev: P2pEvent,
    context: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    relay: &mut DevnetRelayState,
) {
    match ev {
        P2pEvent::Listening(addr) => {
            if let Some(tx) = relay.first_listen_tx.take() {
                let _ = tx.send(addr.to_string());
            }
        }
        P2pEvent::PeerConnected(peer) => {
            let loc = {
                let mut guard = context.write().await;
                guard.peer_count += 1;
                build_locator(guard.chain.store())
            };
            let _ = p2p
                .send(P2pCommand::SendSyncRequest {
                    peer,
                    request: SyncRequest::GetHeaders {
                        locator: loc,
                        stop_hash: Hash256::ZERO,
                    },
                })
                .await;
        }
        P2pEvent::PeerDisconnected(_) => {
            let mut guard = context.write().await;
            guard.peer_count = guard.peer_count.saturating_sub(1);
        }
        P2pEvent::CompactBlockReceived {
            from,
            compact_block,
        } => {
            let bhash = compact_block.header.hash();
            let recon = {
                let guard = context.read().await;
                if guard
                    .chain
                    .store()
                    .get_block_index(&bhash)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    return;
                }
                compact_block.reconstruct(guard.mempool.all_transactions())
            };
            match recon {
                Ok(blk) => {
                    let salt = relay.next_salt();
                    apply_block_and_relay(context, events_tx, p2p, Some(from), blk, Some(salt))
                        .await;
                }
                Err(indices) => {
                    relay.pending_compact.insert(bhash, *compact_block);
                    let _ = p2p
                        .send(P2pCommand::SendSyncRequest {
                            peer: from,
                            request: SyncRequest::GetBlockTxn {
                                block_hash: bhash,
                                indices,
                            },
                        })
                        .await;
                }
            }
        }
        P2pEvent::SyncRequestReceived {
            request, channel, ..
        } => {
            respond_sync_request(request, channel, context, p2p).await;
        }
        P2pEvent::SyncResponseReceived { peer, response, .. } => {
            handle_sync_response_devnet(peer, response, context, events_tx, p2p, relay).await;
        }
        P2pEvent::TransactionReceived { tx, .. } => {
            let mut guard = context.write().await;
            let next_h = guard
                .chain
                .store()
                .tip()
                .ok()
                .flatten()
                .map_or(1, |(h, _)| h + 1);
            let g = &mut *guard;
            let _ = g
                .mempool
                .add_transaction(tx, g.chain.store(), next_h, 1_735_689_605);
        }
    }
}

async fn run_devnet_node_loop(
    context: Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: broadcast::Sender<NodeEvent>,
    mut p2p: P2pHandle,
    mut broadcast_rx: mpsc::UnboundedReceiver<NodeBroadcast>,
    first_listen_tx: Option<tokio::sync::oneshot::Sender<String>>,
) {
    let mut relay = DevnetRelayState {
        first_listen_tx,
        salt_seq: 1,
        ..DevnetRelayState::default()
    };

    loop {
        tokio::select! {
            Some(outbound) = broadcast_rx.recv() => {
                if let NodeBroadcast::Block(blk) = outbound {
                    let salt = relay.next_salt();
                    let _ = p2p.broadcast_compact_block(CompactBlock::from_block(&blk, salt)).await;
                } else if let NodeBroadcast::Transaction(tx) = outbound {
                    let _ = p2p.broadcast_transaction(tx).await;
                }
            }
            Some(ev) = p2p.next_event() => {
                handle_devnet_p2p_event(ev, &context, &events_tx, &p2p, &mut relay).await;
            }
            else => break,
        }
    }
}

async fn spawn_devnet_node(
    idx: usize,
    work_dir: &Path,
    rpc_port: u16,
    bootstrap: Vec<String>,
) -> anyhow::Result<(
    DevnetNode,
    String,
    Arc<RwLock<SharedNodeContext<RedbStore>>>,
)> {
    let params = Network::Regtest.params();
    let node_dir = work_dir.join(format!("node-{idx}"));
    fs::create_dir_all(&node_dir)?;
    let store = RedbStore::open(node_dir.join("chain.redb"))?;
    let chain = ChainManager::new(store, ChainConfig::new(params));
    if chain.store().tip()?.is_none() {
        chain.process_block(build_network_genesis(&params))?;
    }

    let context = Arc::new(RwLock::new(SharedNodeContext {
        chain,
        mempool: TxMempool::new(MempoolConfig::default()),
        latest_vdf: None,
        peer_count: 0,
        mempool_path: None,
    }));
    let (events_tx, _) = broadcast::channel(128);
    let (p2p_tx, p2p_rx) = mpsc::unbounded_channel();
    let rpc_handle = start_rpc_server(
        &RpcConfig {
            bind_addr: format!("127.0.0.1:{rpc_port}"),
            enable_metrics: true,
        },
        NodeRpcState {
            context: Arc::clone(&context),
            events_tx: events_tx.clone(),
            p2p_broadcast_tx: Some(p2p_tx),
            metrics: Arc::new(RpcMetrics::default()),
            enable_metrics: true,
        },
    )
    .await?;

    let p2p_cfg = P2pConfig {
        network: Network::Regtest,
        listen_addr: "/ip4/127.0.0.1/tcp/0".to_owned(),
        listen_port: 0,
        bootstrap_peers: bootstrap,
        target_outbound_peers: 8,
    };
    let (listen_tx, listen_rx) = tokio::sync::oneshot::channel();
    let p2p_handle = P2pNode::spawn(&p2p_cfg, None)?;
    let p2p_cmd = p2p_handle.command_sender();
    let ctx_clone = Arc::clone(&context);
    let relay_task = tokio::spawn(run_devnet_node_loop(
        ctx_clone,
        events_tx,
        p2p_handle,
        p2p_rx,
        Some(listen_tx),
    ));
    let listen_addr = listen_rx
        .await
        .context("node failed to bind P2P listener")?;

    Ok((
        DevnetNode {
            context: Arc::clone(&context),
            p2p_cmd,
            rpc_addr: rpc_handle.local_addr,
            rpc_task: rpc_handle.task,
            relay_task,
        },
        listen_addr,
        context,
    ))
}

fn mine_regtest_block(
    parent: &BlockHeader,
    base_target: u64,
    plot: &PlotFile,
    farmer_sk: &SecretKey,
    vdf: &ClassGroupVdf,
) -> anyhow::Result<Block> {
    let params = Network::Regtest.params();
    let height = parent.height + 1;
    let gen_sig = derive_generation_signature(&parent.vdf.output, height);
    let matched = plot.scan_scoop(&gen_sig, base_target, 10_000)?;
    let vdf_out = vdf.prove(&gen_sig, params.vdf_iterations_per_block);
    let commit = p2tr_key_path_commitment(&farmer_sk.public_key(), None);
    let cb = Transaction::new_coinbase(
        height,
        vec![TxOut {
            value: block_subsidy(height, &params),
            script_commitment: commit,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );
    let mut header = BlockHeader {
        version: 1,
        height,
        timestamp: parent
            .timestamp
            .saturating_add(matched.effective_deadline.max(1)),
        prev_block_hash: parent.hash(),
        tx_merkle_root: merkle_root(&[cb.txid()]),
        witness_merkle_root: merkle_root(&[cb.wtxid()]),
        utxo_commitment: Hash256::ZERO,
        base_target,
        generation_signature: gen_sig,
        plot_id: matched.plot_id.0,
        plot_pubkey: farmer_sk.public_key().0,
        nonce: matched.nonce,
        scoop: matched.scoop,
        commitment_bps: 10_000,
        vdf: VdfProofPayload {
            output: vdf_out.output,
            proof: vdf_out.proof,
            iterations: params.vdf_iterations_per_block,
        },
        signature: [0u8; 64],
    };
    header.signature = farmer_sk.sign(&header.signing_hash()).0;
    Ok(Block {
        header,
        transactions: vec![cb],
    })
}

/// Runs a local `N`-node Regtest devnet with automated plotting, `VDF` proving, and `PoC` mining.
pub async fn run_devnet(
    nodes_count: usize,
    work_dir: &Path,
    target_blocks: Option<u64>,
    base_rpc_port: u16,
) -> anyhow::Result<()> {
    if nodes_count == 0 {
        bail!("--nodes must be at least 1");
    }
    fs::create_dir_all(work_dir)?;

    let farmer_sk = SecretKey::from_bytes([0xD5u8; 32]);
    let plot_id = PlotId::derive(&farmer_sk.public_key().0, &Hash256::ZERO);
    let plot_path = work_dir.join("devnet.plot");
    if !plot_path.exists() {
        write_plot_file(&plot_path, plot_id, 0, 4, Some(2))?;
    }
    let plot = PlotFile::open(&plot_path)?;

    let (seed_node, addr0, _ctx0) =
        spawn_devnet_node(0, work_dir, base_rpc_port, Vec::new()).await?;
    let mut nodes = vec![seed_node];
    for idx in 1..nodes_count {
        let port = base_rpc_port.saturating_add(u16::try_from(idx)?);
        let (node, _, _) = spawn_devnet_node(idx, work_dir, port, vec![addr0.clone()]).await?;
        nodes.push(node);
    }

    for node in &nodes {
        info!(rpc_url = %format!("http://{}", node.rpc_addr), "devnet node online");
    }

    let client = reqwest::Client::new();
    let vdf = ClassGroupVdf::for_network(Network::Regtest);
    let goal = target_blocks.unwrap_or(u64::MAX);
    let mut produced = 0u64;

    while produced < goal {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("devnet shutting down on Ctrl-C");
                break;
            }
            () = tokio::time::sleep(Duration::from_millis(250)) => {
                let (parent, base_target) = {
                    let guard = nodes[0].context.read().await;
                    let store = guard.chain.store();
                    let (_, tip_hash) = store.tip()?.context("missing tip")?;
                    let idx = store.get_block_index(&tip_hash)?.context("missing tip index")?;
                    let bt = if idx.height == 0 {
                        idx.header.base_target
                    } else {
                        let gp = store.get_block_index(&idx.header.prev_block_hash)?.context("missing gp")?;
                        nexari_poc::next_base_target(idx.header.base_target, idx.header.timestamp.saturating_sub(gp.header.timestamp), 5)
                    };
                    (idx.header, bt)
                };
                let block = mine_regtest_block(&parent, base_target, &plot, &farmer_sk, &vdf)?;
                let raw_hex = hex::encode(nexari_primitives::Encode::encode_to_vec(&block));
                let _: serde_json::Value = client
                    .post(format!("http://{}", nodes[0].rpc_addr))
                    .json(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": nexari_rpc::METHOD_SUBMIT_BLOCK,
                        "params": { "hex": raw_hex },
                        "id": 1
                    }))
                    .send()
                    .await?
                    .json()
                    .await?;
                produced += 1;
                info!(height = block.header.height, hash = %block.hash(), "mined devnet block");
            }
        }
    }

    if let Some(target) = target_blocks {
        let mut converged = false;
        for _ in 0..40 {
            let mut tips = Vec::with_capacity(nodes.len());
            for node in &nodes {
                let tip = node.context.read().await.chain.store().tip()?;
                tips.push(tip);
            }
            if let Some(Some((h, hash))) = tips.first().copied()
                && h >= target
                && tips.iter().all(|t| *t == Some((h, hash)))
            {
                info!(height = h, %hash, nodes = nodes.len(), "all devnet nodes converged");
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        if !converged {
            bail!("devnet nodes did not converge to height {target}");
        }
    }

    for node in nodes {
        let _ = node.p2p_cmd.send(P2pCommand::Shutdown).await;
        node.relay_task.abort();
        node.rpc_task.abort();
    }
    Ok(())
}
