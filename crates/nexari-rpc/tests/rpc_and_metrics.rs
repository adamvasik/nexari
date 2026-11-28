#![forbid(unsafe_code)]

use nexari_consensus::{ChainConfig, ChainManager, build_network_genesis};
use nexari_crypto::{ClassGroupVdf, SecretKey, merkle_root};
use nexari_mempool::{MempoolConfig, TxMempool};
use nexari_poc::{
    PlotId, compute_effective_deadline, compute_quality, derive_generation_signature,
    extract_scoop, generate_nonce, scoop_index,
};
use nexari_primitives::{
    Amount, Block, BlockHeader, Encode, Hash256, Network, OutPoint, Transaction, TxIn, TxOut,
    VdfProofPayload, Witness,
};
use nexari_rpc::{
    METHOD_GET_BLOCK, METHOD_GET_BLOCK_TEMPLATE, METHOD_GET_CHAIN_INFO, METHOD_GET_MINING_INFO,
    METHOD_GET_TRANSACTION, METHOD_SEND_RAW_TX, METHOD_SUBMIT_BLOCK, METHOD_SUBMIT_VDF_PROOF,
    NodeRpcState, RpcBlockTemplate, RpcChainInfo, RpcConfig, RpcMetrics, RpcMiningInfo,
    RpcTxResponse, RpcVdfSubmission, SharedNodeContext, start_rpc_server,
};
use nexari_script::{SighashType, p2tr_key_path_commitment, sign_p2tr_key_path};
use nexari_storage::RedbStore;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::{RwLock, broadcast};

async fn rpc_call(client: &reqwest::Client, url: &str, method: &str, params: Value) -> Value {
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
        .expect("HTTP request")
        .json()
        .await
        .expect("JSON response");
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC error for {method}: {resp}"
    );
    resp["result"].clone()
}

fn build_signed_block1(
    genesis: &Block,
    m_info: &RpcMiningInfo,
    gen_sig: Hash256,
    vdf_out: nexari_crypto::VdfProofOutput,
    farmer_sk: &SecretKey,
) -> (Block, nexari_primitives::Hash256, Hash256) {
    let farmer_pub = farmer_sk.public_key();
    let plot_id = PlotId::derive(&farmer_pub.0, &Hash256::ZERO);
    let s_idx = scoop_index(&gen_sig);
    let nonce_bytes = generate_nonce(plot_id, 0);
    let scoop = extract_scoop(&nonce_bytes, s_idx).expect("valid scoop index");
    let quality = compute_quality(&gen_sig, &scoop);
    let deadline =
        compute_effective_deadline(quality, m_info.base_target, 10_000).expect("deadline");
    let block_ts = m_info
        .prev_block_timestamp
        .saturating_add(deadline)
        .max(1_735_689_605);

    let farmer_commit = p2tr_key_path_commitment(&farmer_pub, None);
    let cb = Transaction::new_coinbase(
        1,
        vec![TxOut {
            value: Amount::from_nexa(m_info.coinbase_subsidy_nexa),
            script_commitment: farmer_commit,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );
    let cb_txid = cb.txid();
    let mut header = BlockHeader {
        version: 1,
        height: 1,
        timestamp: block_ts,
        prev_block_hash: genesis.hash(),
        tx_merkle_root: merkle_root(&[cb_txid]),
        witness_merkle_root: merkle_root(&[cb.wtxid()]),
        utxo_commitment: Hash256::ZERO,
        base_target: m_info.base_target,
        generation_signature: gen_sig,
        plot_id: plot_id.0,
        plot_pubkey: farmer_pub.0,
        nonce: 0,
        scoop,
        commitment_bps: 10_000,
        vdf: VdfProofPayload {
            output: vdf_out.output,
            proof: vdf_out.proof,
            iterations: m_info.vdf_iterations,
        },
        signature: [0u8; 64],
    };
    header.signature = farmer_sk.sign(&header.signing_hash()).0;
    (
        Block {
            header,
            transactions: vec![cb],
        },
        cb_txid,
        farmer_commit,
    )
}

async fn verify_tx_and_metrics(
    client: &reqwest::Client,
    base_url: &str,
    cb_txid: Hash256,
    farmer_commit: Hash256,
    subsidy_nexa: u64,
    farmer_sk: &SecretKey,
) {
    let mut signed_tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: cb_txid,
                vout: 0,
            },
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nexa(10_0000_0000),
            script_commitment: farmer_commit,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: vec![Witness::default()],
    };
    let spent_out = TxOut {
        value: Amount::from_nexa(subsidy_nexa),
        script_commitment: farmer_commit,
        assets: Vec::new(),
        datum_hash: None,
    };
    signed_tx.witnesses[0] = sign_p2tr_key_path(
        &signed_tx,
        0,
        &[spent_out],
        farmer_sk,
        None,
        SighashType::All,
    )
    .expect("sign tx");
    let raw_tx_resp: Value = client
        .post(base_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": METHOD_SEND_RAW_TX,
            "params": { "hex": hex::encode(signed_tx.encode_to_vec()) },
            "id": 2
        }))
        .send()
        .await
        .expect("send tx req")
        .json()
        .await
        .expect("send tx json");
    assert_eq!(raw_tx_resp["error"]["code"], -32005);

    let tx_val = rpc_call(
        client,
        base_url,
        METHOD_GET_TRANSACTION,
        json!({ "txid": hex::encode(cb_txid.0) }),
    )
    .await;
    let tx_resp: RpcTxResponse = serde_json::from_value(tx_val).expect("parse tx resp");
    assert!(!tx_resp.in_mempool);
    assert_eq!(tx_resp.block_height, Some(1));

    let metrics_text = client
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .expect("GET /metrics")
        .text()
        .await
        .expect("metrics text");
    assert!(metrics_text.contains("nexari_chain_height 1"));
    assert!(metrics_text.contains("nexari_blocks_submitted_total 1"));
    assert!(metrics_text.contains("nexari_vdf_proofs_submitted_total 1"));
}

#[tokio::test]
async fn rpc_chain_mining_vdf_block_and_tx_flow() {
    let params = Network::Regtest.params();
    let store = RedbStore::in_memory().expect("in-memory store");
    let chain = ChainManager::new(store, ChainConfig::new(params));
    let genesis = build_network_genesis(&params);
    chain.process_block(genesis.clone()).expect("genesis");

    let (events_tx, _) = broadcast::channel(64);
    let state = NodeRpcState {
        context: Arc::new(RwLock::new(SharedNodeContext {
            chain,
            mempool: TxMempool::new(MempoolConfig::default()),
            latest_vdf: None,
            peer_count: 2,
            mempool_path: None,
        })),
        events_tx,
        p2p_broadcast_tx: None,
        metrics: Arc::new(RpcMetrics::default()),
        enable_metrics: true,
    };

    let handle = start_rpc_server(
        &RpcConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            enable_metrics: true,
        },
        state,
    )
    .await
    .expect("start RPC server");
    let base_url = format!("http://{}", handle.local_addr);
    let client = reqwest::Client::new();

    // 1. nexari_getChainInfo + nexari_getBlock(height=0)
    let info_val = rpc_call(&client, &base_url, METHOD_GET_CHAIN_INFO, json!({})).await;
    let info: RpcChainInfo = serde_json::from_value(info_val).expect("parse chain info");
    assert_eq!(info.height, 0);
    assert_eq!(info.peer_count, 2);

    let blk0 = rpc_call(&client, &base_url, METHOD_GET_BLOCK, json!({ "height": 0 })).await;
    assert_eq!(blk0["hash"], hex::encode(genesis.hash().0));

    // 2. nexari_getMiningInfo + submit Wesolowski VDF proof
    let m_val = rpc_call(&client, &base_url, METHOD_GET_MINING_INFO, json!({})).await;
    let m_info: RpcMiningInfo = serde_json::from_value(m_val).expect("parse mining info");
    assert_eq!(m_info.height, 1);
    assert!(!m_info.has_vdf_proof);

    let gen_sig = derive_generation_signature(&genesis.header.vdf.output, 1);
    let vdf_out =
        ClassGroupVdf::for_network(Network::Regtest).prove(&gen_sig, m_info.vdf_iterations);
    let vdf_sub = RpcVdfSubmission {
        height: 1,
        generation_signature: hex::encode(gen_sig.0),
        output_hex: hex::encode(&vdf_out.output),
        proof_hex: hex::encode(&vdf_out.proof),
        iterations: m_info.vdf_iterations,
    };
    let sub_res = rpc_call(
        &client,
        &base_url,
        METHOD_SUBMIT_VDF_PROOF,
        serde_json::to_value(&vdf_sub).expect("serialize vdf"),
    )
    .await;
    assert_eq!(sub_res["accepted"], true);

    // 3. Farmer gets block template, mines height 1 paying farmer key, submits via nexari_submitBlock
    let tpl_val = rpc_call(&client, &base_url, METHOD_GET_BLOCK_TEMPLATE, json!({})).await;
    let tpl: RpcBlockTemplate = serde_json::from_value(tpl_val).expect("parse template");
    assert!(tpl.vdf.is_some());

    let farmer_sk = SecretKey::from_bytes([0x44u8; 32]);
    let (block1, cb_txid, farmer_commit) =
        build_signed_block1(&genesis, &m_info, gen_sig, vdf_out, &farmer_sk);

    let submit_res = rpc_call(
        &client,
        &base_url,
        METHOD_SUBMIT_BLOCK,
        json!({ "hex": hex::encode(block1.encode_to_vec()) }),
    )
    .await;
    assert_eq!(submit_res["status"], "connected_to_tip");
    assert_eq!(submit_res["height"], 1);

    verify_tx_and_metrics(
        &client,
        &base_url,
        cb_txid,
        farmer_commit,
        m_info.coinbase_subsidy_nexa,
        &farmer_sk,
    )
    .await;

    handle.task.abort();
}
