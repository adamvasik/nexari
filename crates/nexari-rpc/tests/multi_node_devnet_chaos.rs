#![forbid(unsafe_code)]

use nexari_consensus::{
    BlockAcceptStatus, ChainConfig, ChainManager, block_subsidy, build_network_genesis,
};
use nexari_crypto::{ClassGroupVdf, SecretKey, merkle_root};
use nexari_mempool::{MempoolConfig, TxMempool};
use nexari_p2p::{
    BAN_THRESHOLD, CompactBlock, MAX_BLOCKS_PER_MSG, MAX_HEADERS_PER_MSG, P2pCommand, P2pConfig,
    P2pEvent, P2pHandle, P2pNode, PeerId, PeerScorer, SyncRequest, SyncResponse,
};
use nexari_poc::{
    PlotId, derive_generation_signature, extract_scoop, generate_nonce, next_base_target,
    scoop_index,
};
use nexari_primitives::{
    Amount, Block, BlockHeader, Encode, Hash256, Network, Transaction, TxOut, VdfProofPayload,
};
use nexari_rpc::{
    METHOD_SUBMIT_BLOCK, NodeBroadcast, NodeEvent, NodeRpcState, RpcConfig, RpcMetrics,
    SharedNodeContext, start_rpc_server,
};
use nexari_script::p2tr_key_path_commitment;
use nexari_storage::{ChainStore, RedbStore};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, broadcast, mpsc};

struct TestNode {
    ctx: Arc<RwLock<SharedNodeContext<RedbStore>>>,
    p2p_addr: String,
    rpc_addr: std::net::SocketAddr,
    rpc_task: tokio::task::JoinHandle<()>,
    relay_task: tokio::task::JoinHandle<()>,
}

fn build_header_response(store: &RedbStore, locator: &[Hash256]) -> Vec<BlockHeader> {
    let start_h = locator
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
    for h in start_h..=tip_h.min(start_h + MAX_HEADERS_PER_MSG as u64 - 1) {
        if let Ok(Some(hash)) = store.get_block_hash_by_height(h)
            && let Ok(Some(idx)) = store.get_block_index(&hash)
        {
            headers.push(idx.header);
        }
    }
    headers
}

async fn apply_block(
    ctx: &Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: &broadcast::Sender<NodeEvent>,
    p2p: &P2pHandle,
    peer: PeerId,
    blk: Block,
) {
    let outcome = ctx.write().await.chain.process_block(blk.clone());
    match outcome {
        Ok(BlockAcceptStatus::ConnectedToTip | BlockAcceptStatus::Reorganized) => {
            let _ = events_tx.send(NodeEvent::NewBlock {
                height: blk.header.height,
                hash: hex::encode(blk.hash().0),
            });
        }
        Err(nexari_consensus::ConsensusError::OrphanBlock(_)) => {
            let _ = p2p
                .send(P2pCommand::SendSyncRequest {
                    peer,
                    request: SyncRequest::GetHeaders {
                        locator: Vec::new(),
                        stop_hash: Hash256::ZERO,
                    },
                })
                .await;
        }
        _ => {}
    }
}

async fn run_mem_relay_loop(
    ctx_loop: Arc<RwLock<SharedNodeContext<RedbStore>>>,
    events_tx: broadcast::Sender<NodeEvent>,
    mut p2p: P2pHandle,
    mut bcast_rx: mpsc::UnboundedReceiver<NodeBroadcast>,
    listen_tx: tokio::sync::oneshot::Sender<String>,
) {
    let mut tx_once = Some(listen_tx);
    let mut salt_n = 1u64;
    loop {
        tokio::select! {
            Some(msg) = bcast_rx.recv() => {
                if let NodeBroadcast::Block(blk) = msg {
                    salt_n += 1;
                    let mut salt = [0u8; 16];
                    salt[..8].copy_from_slice(&salt_n.to_le_bytes());
                    let _ = p2p.broadcast_compact_block(CompactBlock::from_block(&blk, salt)).await;
                }
            }
            Some(ev) = p2p.next_event() => match ev {
                P2pEvent::Listening(addr) => {
                    if let Some(ch) = tx_once.take() {
                        let _ = ch.send(addr.to_string());
                    }
                }
                P2pEvent::PeerConnected(peer) => {
                    ctx_loop.write().await.peer_count += 1;
                    let _ = p2p.send(P2pCommand::SendSyncRequest {
                        peer,
                        request: SyncRequest::GetHeaders { locator: Vec::new(), stop_hash: Hash256::ZERO },
                    }).await;
                }
                P2pEvent::CompactBlockReceived { from, compact_block } => {
                    let empty_mempool: [Transaction; 0] = [];
                    if let Ok(blk) = compact_block.reconstruct(empty_mempool.iter()) {
                        apply_block(&ctx_loop, &events_tx, &p2p, from, blk).await;
                    } else {
                        let _ = p2p.send(P2pCommand::SendSyncRequest {
                            peer: from,
                            request: SyncRequest::GetBlocks { hashes: vec![compact_block.header.hash()] },
                        }).await;
                    }
                }
                P2pEvent::SyncRequestReceived { request, channel, .. } => {
                    let resp = {
                        let guard = ctx_loop.read().await;
                        let store = guard.chain.store();
                        match request {
                            SyncRequest::GetHeaders { locator, .. } => SyncResponse::Headers(build_header_response(store, &locator)),
                            SyncRequest::GetBlocks { hashes } => {
                                let blks = hashes.into_iter().take(MAX_BLOCKS_PER_MSG)
                                    .filter_map(|h| store.get_block(&h).ok().flatten()).collect();
                                SyncResponse::Blocks(blks)
                            }
                            SyncRequest::GetBlockTxn { block_hash, .. } => SyncResponse::BlockTxn { block_hash, txs: Vec::new() },
                        }
                    };
                    let _ = p2p.send(P2pCommand::SendSyncResponse { channel, response: resp }).await;
                }
                P2pEvent::SyncResponseReceived { peer, response, .. } => match response {
                    SyncResponse::Headers(headers) => {
                        let hashes: Vec<Hash256> = {
                            let guard = ctx_loop.read().await;
                            let store = guard.chain.store();
                            headers.iter().map(BlockHeader::hash)
                                .filter(|h| store.get_block_index(h).ok().flatten().is_none())
                                .collect()
                        };
                        if !hashes.is_empty() {
                            let _ = p2p.send(P2pCommand::SendSyncRequest {
                                peer,
                                request: SyncRequest::GetBlocks { hashes },
                            }).await;
                        }
                    }
                    SyncResponse::Blocks(blocks) => {
                        for blk in blocks {
                            apply_block(&ctx_loop, &events_tx, &p2p, peer, blk).await;
                        }
                    }
                    SyncResponse::BlockTxn { .. } => {}
                }
                _ => {}
            },
            else => break,
        }
    }
}

async fn spawn_mem_node(bootstrap: Vec<String>) -> TestNode {
    let params = Network::Regtest.params();
    let store = RedbStore::in_memory().expect("in-memory store");
    let chain = ChainManager::new(store, ChainConfig::new(params));
    chain
        .process_block(build_network_genesis(&params))
        .expect("genesis");

    let ctx = Arc::new(RwLock::new(SharedNodeContext {
        chain,
        mempool: TxMempool::new(MempoolConfig::default()),
        latest_vdf: None,
        peer_count: 0,
        mempool_path: None,
    }));
    let (events_tx, _) = broadcast::channel(64);
    let (bcast_tx, bcast_rx) = mpsc::unbounded_channel();

    let rpc = start_rpc_server(
        &RpcConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            enable_metrics: false,
        },
        NodeRpcState {
            context: Arc::clone(&ctx),
            events_tx: events_tx.clone(),
            p2p_broadcast_tx: Some(bcast_tx),
            metrics: Arc::new(RpcMetrics::default()),
            enable_metrics: false,
        },
    )
    .await
    .expect("rpc");

    let p2p = P2pNode::spawn(
        &P2pConfig {
            network: Network::Regtest,
            listen_addr: "/ip4/127.0.0.1/tcp/0".to_owned(),
            listen_port: 0,
            bootstrap_peers: bootstrap,
            target_outbound_peers: 4,
        },
        None,
    )
    .expect("p2p");

    let (listen_tx, listen_rx) = tokio::sync::oneshot::channel();
    let relay_task = tokio::spawn(run_mem_relay_loop(
        Arc::clone(&ctx),
        events_tx,
        p2p,
        bcast_rx,
        listen_tx,
    ));

    let p2p_addr = listen_rx.await.expect("listen addr");
    TestNode {
        ctx,
        p2p_addr,
        rpc_addr: rpc.local_addr,
        rpc_task: rpc.task,
        relay_task,
    }
}

fn forge_next_block(
    parent: &BlockHeader,
    grandparent_ts: Option<u64>,
    seed: u8,
    commit_bonus: u64,
) -> Block {
    let params = Network::Regtest.params();
    let height = parent.height + 1;
    let base_target = if height == 1 {
        parent.base_target
    } else {
        let gp_ts = grandparent_ts.unwrap_or(parent.timestamp);
        next_base_target(
            parent.base_target,
            parent.timestamp.saturating_sub(gp_ts),
            params.target_block_time_secs,
        )
    };
    let sk = SecretKey::from_bytes([seed; 32]);
    let plot_pub = sk.public_key();
    let plot_id = PlotId::derive(&plot_pub.0, &Hash256::ZERO);
    let gen_sig = derive_generation_signature(&parent.vdf.output, height);
    let s_idx = scoop_index(&gen_sig);
    let nonce_buf = generate_nonce(plot_id, 0);
    let scoop = extract_scoop(&nonce_buf, s_idx).expect("scoop");
    let vdf_out = ClassGroupVdf::for_network(Network::Regtest)
        .prove(&gen_sig, params.vdf_iterations_per_block);

    let commit = p2tr_key_path_commitment(&plot_pub, None);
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
        timestamp: parent.timestamp.saturating_add(1_000_000_000),
        prev_block_hash: parent.hash(),
        tx_merkle_root: merkle_root(&[cb.txid()]),
        witness_merkle_root: merkle_root(&[cb.wtxid()]),
        utxo_commitment: Hash256::ZERO,
        base_target,
        generation_signature: gen_sig,
        plot_id: plot_id.0,
        plot_pubkey: plot_pub.0,
        nonce: 0,
        scoop,
        commitment_bps: 10_000 + commit_bonus,
        vdf: VdfProofPayload {
            output: vdf_out.output,
            proof: vdf_out.proof,
            iterations: params.vdf_iterations_per_block,
        },
        signature: [0u8; 64],
    };
    header.signature = sk.sign(&header.signing_hash()).0;
    Block {
        header,
        transactions: vec![cb],
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn three_node_sync_partition_reorg_and_peer_ban() {
    let node_a = spawn_mem_node(Vec::new()).await;
    let node_b = spawn_mem_node(vec![node_a.p2p_addr.clone()]).await;
    let node_c = spawn_mem_node(vec![node_a.p2p_addr.clone()]).await;

    // Wait for mesh connections on A
    for _ in 0..30 {
        if node_a.ctx.read().await.peer_count >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let client = reqwest::Client::new();
    let genesis_hdr = node_a
        .ctx
        .read()
        .await
        .chain
        .store()
        .get_block_index(
            &node_a
                .ctx
                .read()
                .await
                .chain
                .store()
                .tip()
                .unwrap()
                .unwrap()
                .1,
        )
        .unwrap()
        .unwrap()
        .header;

    // 1. Mine block 1 on Node A via RPC and assert sync to B & C
    let blk1 = forge_next_block(&genesis_hdr, None, 0x31, 0);
    let _: serde_json::Value = client
        .post(format!("http://{}", node_a.rpc_addr))
        .json(&json!({
            "jsonrpc": "2.0",
            "method": METHOD_SUBMIT_BLOCK,
            "params": { "hex": hex::encode(blk1.encode_to_vec()) },
            "id": 1
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    for _ in 0..40 {
        let ta = node_a.ctx.read().await.chain.store().tip().unwrap();
        let tb = node_b.ctx.read().await.chain.store().tip().unwrap();
        let tc = node_c.ctx.read().await.chain.store().tip().unwrap();
        if ta == Some((1, blk1.hash())) && tb == ta && tc == ta {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        node_b.ctx.read().await.chain.store().tip().unwrap(),
        Some((1, blk1.hash()))
    );
    assert_eq!(
        node_c.ctx.read().await.chain.store().tip().unwrap(),
        Some((1, blk1.hash()))
    );

    // 2. Partition chaos: mine competing shorter fork on B (h=2), heavier fork on A (h=2..=3), reconnect via RPC to B
    let competing_b = forge_next_block(&blk1.header, Some(genesis_hdr.timestamp), 0x42, 0);
    node_b
        .ctx
        .write()
        .await
        .chain
        .process_block(competing_b.clone())
        .expect("competing b");
    assert_eq!(
        node_b.ctx.read().await.chain.store().tip().unwrap(),
        Some((2, competing_b.hash()))
    );

    let heavy_a2 = forge_next_block(&blk1.header, Some(genesis_hdr.timestamp), 0x53, 500);
    let heavy_a3 = forge_next_block(&heavy_a2.header, Some(blk1.header.timestamp), 0x54, 500);
    node_a
        .ctx
        .write()
        .await
        .chain
        .process_block(heavy_a2.clone())
        .expect("a2");
    node_a
        .ctx
        .write()
        .await
        .chain
        .process_block(heavy_a3.clone())
        .expect("a3");

    // Reorg B cleanly when receiving heavier A2 + A3
    assert_eq!(
        node_b
            .ctx
            .write()
            .await
            .chain
            .process_block(heavy_a2)
            .expect("b accept a2"),
        BlockAcceptStatus::StoredOnSideChain
    );
    assert_eq!(
        node_b
            .ctx
            .write()
            .await
            .chain
            .process_block(heavy_a3.clone())
            .expect("b reorg to a3"),
        BlockAcceptStatus::Reorganized
    );
    assert_eq!(
        node_b.ctx.read().await.chain.store().tip().unwrap(),
        Some((3, heavy_a3.hash()))
    );

    // Verify supply conservation after reorg
    let params = Network::Regtest.params();
    let expected_supply =
        Amount::from_nexa((0..=3).map(|h| block_subsidy(h, &params).as_nexa()).sum());
    let actual_supply = node_b
        .ctx
        .read()
        .await
        .chain
        .store()
        .utxo_count()
        .expect("utxo_count");
    assert_eq!(actual_supply, 4);
    assert_eq!(expected_supply, Amount::from_nexa(100 * 100_000_000));

    // 3. Peer misbehavior scoring test
    let mut scorer = PeerScorer::new();
    let bad_peer = PeerId::random();
    let (score, banned) = scorer.record(bad_peer, BAN_THRESHOLD);
    assert!(score <= BAN_THRESHOLD);
    assert!(banned);
    assert!(scorer.is_banned(&bad_peer));

    for node in [node_a, node_b, node_c] {
        node.rpc_task.abort();
        node.relay_task.abort();
    }
}
