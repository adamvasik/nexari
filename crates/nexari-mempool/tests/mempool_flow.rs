use nexari_consensus::{ChainConfig, ChainManager, block_subsidy};
use nexari_crypto::{SecretKey, merkle_root};
use nexari_mempool::{AddTxOutcome, MempoolConfig, MempoolError, TxMempool};
use nexari_primitives::codec::Encode;
use nexari_primitives::{
    Amount, Block, BlockHeader, Hash256, HashDomain, Network, OutPoint, Transaction, TxIn, TxOut,
    VdfProofPayload,
};
use nexari_script::{SighashType, p2tr_key_path_commitment, sign_p2tr_key_path};
use nexari_storage::{ChainStore, RedbStore};
use tempfile::tempdir;

fn make_coinbase_block(
    height: u64,
    prev: Hash256,
    plot_sk: &SecretKey,
    outputs: Vec<TxOut>,
    params: &nexari_primitives::NetworkParams,
) -> Block {
    let cb = Transaction::new_coinbase(height, outputs);
    let txids = vec![cb.txid()];
    let wtxids = vec![cb.wtxid()];
    let pk = plot_sk.public_key().0;
    let mut header = BlockHeader {
        version: 1,
        height,
        timestamp: 1_700_000_000 + height * params.target_block_time_secs,
        prev_block_hash: prev,
        tx_merkle_root: merkle_root(&txids),
        witness_merkle_root: merkle_root(&wtxids),
        utxo_commitment: Hash256::ZERO,
        base_target: 1_000,
        generation_signature: Hash256::domain_hash(HashDomain::PocChallenge, &height.to_le_bytes()),
        plot_id: Hash256::domain_hash(HashDomain::PlotId, &pk),
        plot_pubkey: pk,
        nonce: height,
        scoop: [0u8; 64],
        commitment_bps: 10_000,
        vdf: VdfProofPayload::default(),
        signature: [0u8; 64],
    };
    header.signature = plot_sk.sign(&header.signing_hash()).0;
    Block {
        header,
        transactions: vec![cb],
    }
}

fn sign_single_input_tx(
    prevout: OutPoint,
    spent_out: &TxOut,
    signer: &SecretKey,
    recipient_commit: Hash256,
    output_value: Amount,
    sequence: u32,
) -> Transaction {
    let mut tx = Transaction {
        version: 1,
        inputs: vec![TxIn { prevout, sequence }],
        outputs: vec![TxOut {
            value: output_value,
            script_commitment: recipient_commit,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    let w = sign_p2tr_key_path(
        &tx,
        0,
        std::slice::from_ref(spent_out),
        signer,
        None,
        SighashType::All,
    )
    .unwrap();
    tx.witnesses.push(w);
    tx
}

fn setup_funded_chain() -> (
    ChainManager<RedbStore>,
    SecretKey,
    SecretKey,
    OutPoint,
    TxOut,
    OutPoint,
    TxOut,
) {
    let params = Network::Regtest.params();
    let store = RedbStore::in_memory().unwrap();
    let chain = ChainManager::new(store, ChainConfig::for_testing(params));
    let plot_sk = SecretKey::generate();
    let sk_a = SecretKey::generate();
    let sk_b = SecretKey::generate();
    let commit_a = p2tr_key_path_commitment(&sk_a.public_key(), None);
    let commit_b = p2tr_key_path_commitment(&sk_b.public_key(), None);

    let subsidy = block_subsidy(0, &params);
    let half = Amount::from_nexa(subsidy.as_nexa() / 2);
    let b0 = make_coinbase_block(
        0,
        Hash256::ZERO,
        &plot_sk,
        vec![
            TxOut {
                value: half,
                script_commitment: commit_a,
                assets: Vec::new(),
                datum_hash: None,
            },
            TxOut {
                value: half,
                script_commitment: commit_b,
                assets: Vec::new(),
                datum_hash: None,
            },
        ],
        &params,
    );
    chain.process_block(b0.clone()).unwrap();

    let cb_txid = b0.transactions[0].txid();
    let op_a = OutPoint {
        txid: cb_txid,
        vout: 0,
    };
    let out_a = b0.transactions[0].outputs[0].clone();
    let op_b = OutPoint {
        txid: cb_txid,
        vout: 1,
    };
    let out_b = b0.transactions[0].outputs[1].clone();

    (chain, sk_a, sk_b, op_a, out_a, op_b, out_b)
}

#[test]
fn cpfp_prioritizes_parent_and_high_fee_child_in_topological_order() {
    let (chain, sk_a, sk_b, op_a, out_a, op_b, out_b) = setup_funded_chain();
    let dest_sk = SecretKey::generate();
    let dest_commit = p2tr_key_path_commitment(&dest_sk.public_key(), None);
    let commit_a = p2tr_key_path_commitment(&sk_a.public_key(), None);

    let cfg = MempoolConfig {
        coinbase_maturity: 1,
        min_fee_rate_nexa_per_kb: 1_000,
        ..MempoolConfig::default()
    };
    let mut mempool = TxMempool::new(cfg);

    // Low-fee parent (fee = 500 nexa)
    let parent = sign_single_input_tx(
        op_a,
        &out_a,
        &sk_a,
        commit_a,
        out_a.value.checked_sub(Amount::from_nexa(500)).unwrap(),
        u32::MAX,
    );
    let parent_op = OutPoint {
        txid: parent.txid(),
        vout: 0,
    };
    let parent_out = parent.outputs[0].clone();

    // High-fee CPFP child (fee = 1_000_000 nexa)
    let child = sign_single_input_tx(
        parent_op,
        &parent_out,
        &sk_a,
        dest_commit,
        parent_out
            .value
            .checked_sub(Amount::from_nexa(1_000_000))
            .unwrap(),
        u32::MAX,
    );

    // Medium standalone tx (fee = 50_000 nexa)
    let mid = sign_single_input_tx(
        op_b,
        &out_b,
        &sk_b,
        dest_commit,
        out_b.value.checked_sub(Amount::from_nexa(50_000)).unwrap(),
        u32::MAX,
    );

    assert_eq!(
        mempool
            .add_transaction(parent.clone(), chain.store(), 1, 100)
            .unwrap(),
        AddTxOutcome::Accepted(parent.txid())
    );
    assert_eq!(
        mempool
            .add_transaction(child.clone(), chain.store(), 1, 101)
            .unwrap(),
        AddTxOutcome::Accepted(child.txid())
    );
    assert_eq!(
        mempool
            .add_transaction(mid.clone(), chain.store(), 1, 102)
            .unwrap(),
        AddTxOutcome::Accepted(mid.txid())
    );

    // Restrict block byte budget to fit only 2 transactions -> CPFP must select [parent, child]
    let two_tx_budget = parent.encode_to_vec().len() + child.encode_to_vec().len();
    let selected = mempool.select_for_block(two_tx_budget, 100_000);
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].txid(), parent.txid());
    assert_eq!(selected[1].txid(), child.txid());
}

#[test]
fn rbf_replaces_signaling_tx_and_rejects_non_signaling_or_underpaying() {
    let (chain, sk_a, sk_b, op_a, out_a, op_b, out_b) = setup_funded_chain();
    let dest_commit = p2tr_key_path_commitment(&SecretKey::generate().public_key(), None);
    let cfg = MempoolConfig {
        coinbase_maturity: 1,
        min_fee_rate_nexa_per_kb: 1_000,
        rbf_fee_increment_nexa: 5_000,
        ..MempoolConfig::default()
    };
    let mut mempool = TxMempool::new(cfg);

    // Signaling tx (sequence = 10 < u32::MAX - 1), fee = 10_000
    let tx_orig = sign_single_input_tx(
        op_a,
        &out_a,
        &sk_a,
        dest_commit,
        out_a.value.checked_sub(Amount::from_nexa(10_000)).unwrap(),
        10,
    );
    mempool
        .add_transaction(tx_orig.clone(), chain.store(), 1, 100)
        .unwrap();

    // Underpaying replacement (fee = 11_000 < 10_000 + 5_000) is rejected
    let tx_low = sign_single_input_tx(
        op_a,
        &out_a,
        &sk_a,
        dest_commit,
        out_a.value.checked_sub(Amount::from_nexa(11_000)).unwrap(),
        11,
    );
    assert!(matches!(
        mempool.add_transaction(tx_low, chain.store(), 1, 101),
        Err(MempoolError::RbfRejected(_))
    ));

    // Valid RBF replacement (fee = 20_000) evicts tx_orig
    let tx_high = sign_single_input_tx(
        op_a,
        &out_a,
        &sk_a,
        dest_commit,
        out_a.value.checked_sub(Amount::from_nexa(20_000)).unwrap(),
        12,
    );
    let outcome = mempool
        .add_transaction(tx_high.clone(), chain.store(), 1, 102)
        .unwrap();
    assert_eq!(
        outcome,
        AddTxOutcome::Replaced {
            txid: tx_high.txid(),
            evicted: vec![tx_orig.txid()],
        }
    );
    assert!(!mempool.contains(&tx_orig.txid()));
    assert!(mempool.contains(&tx_high.txid()));

    // Non-signaling tx (sequence = u32::MAX) cannot be replaced
    let tx_final = sign_single_input_tx(
        op_b,
        &out_b,
        &sk_b,
        dest_commit,
        out_b.value.checked_sub(Amount::from_nexa(10_000)).unwrap(),
        u32::MAX,
    );
    mempool
        .add_transaction(tx_final, chain.store(), 1, 103)
        .unwrap();

    let tx_final_replace = sign_single_input_tx(
        op_b,
        &out_b,
        &sk_b,
        dest_commit,
        out_b.value.checked_sub(Amount::from_nexa(50_000)).unwrap(),
        u32::MAX,
    );
    assert!(matches!(
        mempool.add_transaction(tx_final_replace, chain.store(), 1, 104),
        Err(MempoolError::RbfRejected(_))
    ));
}

#[test]
fn orphan_resolution_and_disk_persistence_and_reorg_sync() {
    let (chain, sk_a, _, op_a, out_a, _, _) = setup_funded_chain();
    let commit_a = p2tr_key_path_commitment(&sk_a.public_key(), None);
    let cfg = MempoolConfig {
        coinbase_maturity: 1,
        min_fee_rate_nexa_per_kb: 1_000,
        ..MempoolConfig::default()
    };
    let mut mempool = TxMempool::new(cfg);

    let parent = sign_single_input_tx(
        op_a,
        &out_a,
        &sk_a,
        commit_a,
        out_a.value.checked_sub(Amount::from_nexa(10_000)).unwrap(),
        u32::MAX,
    );
    let child = sign_single_input_tx(
        OutPoint {
            txid: parent.txid(),
            vout: 0,
        },
        &parent.outputs[0],
        &sk_a,
        commit_a,
        parent.outputs[0]
            .value
            .checked_sub(Amount::from_nexa(10_000))
            .unwrap(),
        u32::MAX,
    );

    // Submit child before parent -> StoredAsOrphan
    assert_eq!(
        mempool
            .add_transaction(child.clone(), chain.store(), 1, 200)
            .unwrap(),
        AddTxOutcome::StoredAsOrphan(child.txid())
    );
    assert_eq!(mempool.orphan_count(), 1);
    assert_eq!(mempool.len(), 0);

    // Submitting parent automatically promotes child!
    assert_eq!(
        mempool
            .add_transaction(parent.clone(), chain.store(), 1, 201)
            .unwrap(),
        AddTxOutcome::Accepted(parent.txid())
    );
    assert_eq!(mempool.orphan_count(), 0);
    assert_eq!(mempool.len(), 2);

    // Persist & reload from disk
    let dir = tempdir().unwrap();
    let mempool_path = dir.path().join("mempool.bin");
    mempool.save_to_file(&mempool_path).unwrap();
    let mut reloaded =
        TxMempool::load_from_file(&mempool_path, cfg, chain.store(), 1, 202).unwrap();
    assert_eq!(reloaded.len(), 2);
    assert!(reloaded.contains(&parent.txid()));
    assert!(reloaded.contains(&child.txid()));

    // Connecting a block containing parent removes parent and keeps child; disconnecting restores parent!
    let mut b1 = make_coinbase_block(
        1,
        chain.store().tip().unwrap().unwrap().1,
        &SecretKey::generate(),
        vec![TxOut {
            value: block_subsidy(1, &chain.config().params)
                .checked_add(Amount::from_nexa(10_000))
                .unwrap(),
            script_commitment: commit_a,
            assets: Vec::new(),
            datum_hash: None,
        }],
        &chain.config().params,
    );
    b1.transactions.push(parent.clone());
    let txids: Vec<Hash256> = b1.transactions.iter().map(Transaction::txid).collect();
    let wtxids: Vec<Hash256> = b1.transactions.iter().map(Transaction::wtxid).collect();
    b1.header.tx_merkle_root = merkle_root(&txids);
    b1.header.witness_merkle_root = merkle_root(&wtxids);

    reloaded.on_block_connected(&b1);
    assert!(!reloaded.contains(&parent.txid()));
    assert!(reloaded.contains(&child.txid()));

    reloaded.on_block_disconnected(&b1, chain.store(), 1, 205);
    assert!(reloaded.contains(&parent.txid()));
    assert!(reloaded.contains(&child.txid()));
}
