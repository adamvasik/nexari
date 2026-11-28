#![forbid(unsafe_code)]

use nexari_crypto::merkle_root;
use nexari_p2p::{
    CompactBlock, P2pCommand, P2pConfig, P2pEvent, P2pNode, SyncRequest, SyncResponse,
};
use nexari_primitives::{
    Amount, Block, BlockHeader, Hash256, HashDomain, Network, OutPoint, Transaction, TxIn, TxOut,
    VdfProofPayload, Witness,
};
use std::time::Duration;
use tokio::time::timeout;

fn dummy_block_with_tx() -> Block {
    let cb = Transaction::new_coinbase(
        1,
        vec![TxOut {
            value: Amount::from_nexa(25_0000_0000),
            script_commitment: Hash256::domain_hash(HashDomain::BlockHeader, b"miner"),
            assets: Vec::new(),
            datum_hash: None,
        }],
    );
    let user_tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: Hash256::domain_hash(HashDomain::TxId, b"prev"),
                vout: 0,
            },
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nexa(10_0000_0000),
            script_commitment: Hash256::domain_hash(HashDomain::BlockHeader, b"recipient"),
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: vec![Witness {
            items: vec![vec![0x01, 0x02, 0x03]],
        }],
    };
    let tx_merkle_root = merkle_root(&[cb.txid(), user_tx.txid()]);
    let witness_merkle_root = merkle_root(&[cb.wtxid(), user_tx.wtxid()]);
    Block {
        header: BlockHeader {
            version: 1,
            height: 1,
            timestamp: 1_735_689_620,
            prev_block_hash: Hash256::domain_hash(HashDomain::BlockHeader, b"genesis"),
            tx_merkle_root,
            witness_merkle_root,
            utxo_commitment: Hash256::ZERO,
            base_target: 1_000_000,
            generation_signature: Hash256::domain_hash(HashDomain::PocChallenge, b"gen1"),
            plot_id: Hash256([1u8; 32]),
            plot_pubkey: [2u8; 32],
            nonce: 42,
            scoop: [3u8; 64],
            commitment_bps: 10_000,
            vdf: VdfProofPayload::default(),
            signature: [0u8; 64],
        },
        transactions: vec![cb, user_tx],
    }
}

#[test]
fn compact_block_roundtrip_and_missing_detection() {
    let block = dummy_block_with_tx();
    let salt = [9u8; 16];
    let compact = CompactBlock::from_block(&block, salt);
    assert_eq!(compact.prefilled_txs.len(), 1);
    assert_eq!(compact.short_ids.len(), 2);

    // Without user_tx in mempool, slot 1 is reported missing.
    assert_eq!(compact.reconstruct(&[]), Err(vec![1]));

    // With user_tx in mempool, full block reconstructs identically.
    let reconstructed = compact
        .reconstruct([&block.transactions[1]])
        .expect("reconstruct with mempool tx");
    assert_eq!(reconstructed, block);
}

#[tokio::test]
async fn two_nodes_connect_and_exchange_sync_headers() {
    let mut node_a = P2pNode::spawn(
        &P2pConfig {
            network: Network::Regtest,
            listen_addr: "/ip4/127.0.0.1/tcp/0".to_owned(),
            listen_port: 0,
            bootstrap_peers: Vec::new(),
            target_outbound_peers: 4,
        },
        None,
    )
    .expect("spawn node A");

    let addr_a = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(P2pEvent::Listening(addr)) = node_a.next_event().await {
                break addr;
            }
        }
    })
    .await
    .expect("node A listen addr");

    let mut node_b = P2pNode::spawn(
        &P2pConfig {
            network: Network::Regtest,
            listen_addr: "/ip4/127.0.0.1/tcp/0".to_owned(),
            listen_port: 0,
            bootstrap_peers: vec![addr_a.to_string()],
            target_outbound_peers: 4,
        },
        None,
    )
    .expect("spawn node B");

    let peer_a = node_a.local_peer_id();
    let peer_b = node_b.local_peer_id();

    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(P2pEvent::PeerConnected(p)) = node_b.next_event().await
                && p == peer_a
            {
                break;
            }
        }
    })
    .await
    .expect("node B connected to node A");

    node_b
        .send(P2pCommand::SendSyncRequest {
            peer: peer_a,
            request: SyncRequest::GetHeaders {
                locator: vec![Hash256::ZERO],
                stop_hash: Hash256::ZERO,
            },
        })
        .await
        .expect("send GetHeaders");

    let sample_header = dummy_block_with_tx().header;
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(P2pEvent::SyncRequestReceived {
                peer,
                request,
                channel,
            }) = node_a.next_event().await
            {
                assert_eq!(peer, peer_b);
                assert!(matches!(request, SyncRequest::GetHeaders { .. }));
                node_a
                    .send(P2pCommand::SendSyncResponse {
                        channel,
                        response: SyncResponse::Headers(vec![sample_header.clone()]),
                    })
                    .await
                    .expect("send Headers");
                break;
            }
        }
    })
    .await
    .expect("node A received GetHeaders");

    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(P2pEvent::SyncResponseReceived { peer, response, .. }) =
                node_b.next_event().await
            {
                assert_eq!(peer, peer_a);
                assert_eq!(response, SyncResponse::Headers(vec![sample_header.clone()]));
                break;
            }
        }
    })
    .await
    .expect("node B received Headers");

    node_a.shutdown().await.expect("shutdown A");
    node_b.shutdown().await.expect("shutdown B");
}
