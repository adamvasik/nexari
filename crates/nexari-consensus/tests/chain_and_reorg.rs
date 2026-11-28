use nexari_consensus::{
    BlockAcceptStatus, ChainConfig, ChainManager, ConsensusError, EquivocationProof, block_subsidy,
    verify_equivocation_proof,
};
use nexari_crypto::{SecretKey, merkle_root};
use nexari_primitives::{
    Amount, AssetAmount, AssetId, Block, BlockHeader, Hash256, HashDomain, Network, NetworkParams,
    OutPoint, Transaction, TxIn, TxOut, VdfProofPayload,
};
use nexari_script::{SighashType, p2tr_key_path_commitment, sign_p2tr_key_path};
use nexari_storage::{ChainStore, RedbStore};

struct BlockBuildInput<'a> {
    height: u64,
    prev_block_hash: Hash256,
    base_target: u64,
    plot_sk: &'a SecretKey,
    extra_txs: Vec<Transaction>,
    miner_commitment: Hash256,
    fees: Amount,
    params: &'a NetworkParams,
}

fn build_signed_block(spec: BlockBuildInput<'_>) -> Block {
    let reward = block_subsidy(spec.height, spec.params)
        .checked_add(spec.fees)
        .unwrap();
    let cb = Transaction::new_coinbase(
        spec.height,
        vec![TxOut {
            value: reward,
            script_commitment: spec.miner_commitment,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );

    let mut txs = Vec::with_capacity(1 + spec.extra_txs.len());
    txs.push(cb);
    txs.extend(spec.extra_txs);

    let txids: Vec<Hash256> = txs.iter().map(Transaction::txid).collect();
    let wtxids: Vec<Hash256> = txs.iter().map(Transaction::wtxid).collect();
    let pk = spec.plot_sk.public_key().0;
    let plot_id = Hash256::domain_hash(HashDomain::PlotId, &pk);

    let mut header = BlockHeader {
        version: 1,
        height: spec.height,
        timestamp: 1_700_000_000 + spec.height * spec.params.target_block_time_secs,
        prev_block_hash: spec.prev_block_hash,
        tx_merkle_root: merkle_root(&txids),
        witness_merkle_root: merkle_root(&wtxids),
        utxo_commitment: Hash256::ZERO,
        base_target: spec.base_target,
        generation_signature: Hash256::domain_hash(
            HashDomain::PocChallenge,
            &spec.height.to_le_bytes(),
        ),
        plot_id,
        plot_pubkey: pk,
        nonce: spec.height,
        scoop: [0u8; 64],
        commitment_bps: 10_000,
        vdf: VdfProofPayload::default(),
        signature: [0u8; 64],
    };
    header.signature = spec.plot_sk.sign(&header.signing_hash()).0;

    Block {
        header,
        transactions: txs,
    }
}

fn make_p2tr_tx(
    prevout: OutPoint,
    spent_out: &TxOut,
    signer: &SecretKey,
    output_value: Amount,
    recipient_commit: Hash256,
) -> Transaction {
    let mut tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout,
            sequence: u32::MAX,
        }],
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

#[test]
#[allow(clippy::too_many_lines)]
fn signed_chain_with_maturity_and_intra_block_spend() {
    let params = Network::Regtest.params();
    let chain = ChainManager::new(
        RedbStore::in_memory().unwrap(),
        ChainConfig {
            coinbase_maturity: 2,
            ..ChainConfig::for_testing(params)
        },
    );

    let plot_sk = SecretKey::generate();
    let alice_sk = SecretKey::generate();
    let alice_commit = p2tr_key_path_commitment(&alice_sk.public_key(), None);
    let bob_sk = SecretKey::generate();
    let bob_commit = p2tr_key_path_commitment(&bob_sk.public_key(), None);

    let b0 = build_signed_block(BlockBuildInput {
        height: 0,
        prev_block_hash: Hash256::ZERO,
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![],
        miner_commitment: alice_commit,
        fees: Amount::ZERO,
        params: &params,
    });
    assert_eq!(
        chain.process_block(b0.clone()).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );
    let cb0_outpoint = OutPoint {
        txid: b0.transactions[0].txid(),
        vout: 0,
    };
    let cb0_txout = b0.transactions[0].outputs[0].clone();

    // Attempting to spend genesis coinbase at height 1 (maturity=2) must fail
    let immature_tx = make_p2tr_tx(
        cb0_outpoint,
        &cb0_txout,
        &alice_sk,
        Amount::from_nex(24).unwrap(),
        bob_commit,
    );
    let bad_b1 = build_signed_block(BlockBuildInput {
        height: 1,
        prev_block_hash: b0.hash(),
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![immature_tx],
        miner_commitment: alice_commit,
        fees: Amount::from_nex(1).unwrap(),
        params: &params,
    });
    assert_eq!(
        chain.process_block(bad_b1),
        Err(ConsensusError::ImmatureCoinbase)
    );

    let b1 = build_signed_block(BlockBuildInput {
        height: 1,
        prev_block_hash: b0.hash(),
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![],
        miner_commitment: alice_commit,
        fees: Amount::ZERO,
        params: &params,
    });
    assert_eq!(
        chain.process_block(b1.clone()).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );

    // At height 2, genesis coinbase is mature; build tx1 (Alice -> Bob) + intra-block tx2 (Bob -> Alice)
    let tx1 = make_p2tr_tx(
        cb0_outpoint,
        &cb0_txout,
        &alice_sk,
        Amount::from_nex(24).unwrap(),
        bob_commit,
    );
    let tx1_outpoint = OutPoint {
        txid: tx1.txid(),
        vout: 0,
    };
    let tx2 = make_p2tr_tx(
        tx1_outpoint,
        &tx1.outputs[0],
        &bob_sk,
        Amount::from_nex(23).unwrap(),
        alice_commit,
    );

    let b2 = build_signed_block(BlockBuildInput {
        height: 2,
        prev_block_hash: b1.hash(),
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![tx1, tx2.clone()],
        miner_commitment: alice_commit,
        fees: Amount::from_nex(2).unwrap(),
        params: &params,
    });
    assert_eq!(
        chain.process_block(b2.clone()).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );
    assert_eq!(chain.store().tip().unwrap(), Some((2, b2.hash())));
    assert!(!chain.store().contains_utxo(&cb0_outpoint).unwrap());
    assert!(!chain.store().contains_utxo(&tx1_outpoint).unwrap());
    assert!(
        chain
            .store()
            .contains_utxo(&OutPoint {
                txid: tx2.txid(),
                vout: 0
            })
            .unwrap()
    );
}

#[test]
fn native_asset_conservation_is_enforced() {
    let params = Network::Regtest.params();
    let chain = ChainManager::new(
        RedbStore::in_memory().unwrap(),
        ChainConfig::for_testing(params),
    );
    let plot_sk = SecretKey::generate();
    let alice_sk = SecretKey::generate();
    let alice_commit = p2tr_key_path_commitment(&alice_sk.public_key(), None);
    let asset_id = AssetId(Hash256::from_bytes([0x55; 32]));

    let b0 = build_signed_block(BlockBuildInput {
        height: 0,
        prev_block_hash: Hash256::ZERO,
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![],
        miner_commitment: alice_commit,
        fees: Amount::ZERO,
        params: &params,
    });
    chain.process_block(b0.clone()).unwrap();

    let cb0_outpoint = OutPoint {
        txid: b0.transactions[0].txid(),
        vout: 0,
    };
    let mut bad_asset_tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: cb0_outpoint,
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(24).unwrap(),
            script_commitment: alice_commit,
            assets: vec![AssetAmount {
                asset_id,
                amount: 100,
            }],
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    let w = sign_p2tr_key_path(
        &bad_asset_tx,
        0,
        std::slice::from_ref(&b0.transactions[0].outputs[0]),
        &alice_sk,
        None,
        SighashType::All,
    )
    .unwrap();
    bad_asset_tx.witnesses.push(w);

    let b1 = build_signed_block(BlockBuildInput {
        height: 1,
        prev_block_hash: b0.hash(),
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![bad_asset_tx],
        miner_commitment: alice_commit,
        fees: Amount::from_nex(1).unwrap(),
        params: &params,
    });
    assert!(matches!(
        chain.process_block(b1),
        Err(ConsensusError::InvalidTransaction(_))
    ));
}

fn make_empty_block(
    height: u64,
    prev_block_hash: Hash256,
    base_target: u64,
    plot_sk: &SecretKey,
    miner_commitment: Hash256,
    params: &NetworkParams,
) -> Block {
    build_signed_block(BlockBuildInput {
        height,
        prev_block_hash,
        base_target,
        plot_sk,
        extra_txs: vec![],
        miner_commitment,
        fees: Amount::ZERO,
        params,
    })
}

#[test]
fn deep_atomic_reorg_equivalence_and_invalid_fork_safety() {
    let params = Network::Regtest.params();
    let chain_main = ChainManager::new(
        RedbStore::in_memory().unwrap(),
        ChainConfig::for_testing(params),
    );
    let chain_ref = ChainManager::new(
        RedbStore::in_memory().unwrap(),
        ChainConfig::for_testing(params),
    );

    let plot_a = SecretKey::generate();
    let plot_b = SecretKey::generate();
    let miner_a = p2tr_key_path_commitment(&plot_a.public_key(), None);
    let miner_b = p2tr_key_path_commitment(&plot_b.public_key(), None);

    let g = make_empty_block(0, Hash256::ZERO, 1_000, &plot_a, miner_a, &params);
    chain_main.process_block(g.clone()).unwrap();
    chain_ref.process_block(g.clone()).unwrap();

    let a1 = make_empty_block(1, g.hash(), 1_000, &plot_a, miner_a, &params);
    let a2 = make_empty_block(2, a1.hash(), 1_000, &plot_a, miner_a, &params);
    assert_eq!(
        chain_main.process_block(a1).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );
    assert_eq!(
        chain_main.process_block(a2.clone()).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );

    let b1 = make_empty_block(1, g.hash(), 1_000, &plot_b, miner_b, &params);
    let b2 = make_empty_block(2, b1.hash(), 1_000, &plot_b, miner_b, &params);
    let b3 = make_empty_block(3, b2.hash(), 500, &plot_b, miner_b, &params);

    assert_eq!(
        chain_main.process_block(b1.clone()).unwrap(),
        BlockAcceptStatus::StoredOnSideChain
    );
    assert_eq!(
        chain_main.process_block(b2.clone()).unwrap(),
        BlockAcceptStatus::StoredOnSideChain
    );
    assert_eq!(
        chain_main.process_block(b3.clone()).unwrap(),
        BlockAcceptStatus::Reorganized
    );

    chain_ref.process_block(b1).unwrap();
    chain_ref.process_block(b2).unwrap();
    chain_ref.process_block(b3.clone()).unwrap();

    assert_eq!(
        chain_main.store().tip().unwrap(),
        chain_ref.store().tip().unwrap()
    );
    assert_eq!(
        chain_main.store().utxo_count().unwrap(),
        chain_ref.store().utxo_count().unwrap()
    );
    assert_eq!(
        chain_main.store().get_utxos_by_script(&miner_a).unwrap(),
        chain_ref.store().get_utxos_by_script(&miner_a).unwrap()
    );
    assert_eq!(
        chain_main.store().get_utxos_by_script(&miner_b).unwrap(),
        chain_ref.store().get_utxos_by_script(&miner_b).unwrap()
    );

    let mut bad_b4 = make_empty_block(4, b3.hash(), 100, &plot_a, miner_a, &params);
    bad_b4.transactions[0].outputs[0].value = Amount::from_nex(999).unwrap();
    let txids: Vec<Hash256> = bad_b4.transactions.iter().map(Transaction::txid).collect();
    let wtxids: Vec<Hash256> = bad_b4.transactions.iter().map(Transaction::wtxid).collect();
    bad_b4.header.tx_merkle_root = merkle_root(&txids);
    bad_b4.header.witness_merkle_root = merkle_root(&wtxids);
    bad_b4.header.signature = plot_a.sign(&bad_b4.header.signing_hash()).0;

    assert_eq!(
        chain_main.process_block(bad_b4),
        Err(ConsensusError::ExcessiveCoinbaseReward)
    );
    assert_eq!(chain_main.store().tip().unwrap(), Some((3, b3.hash())));
    assert!(
        !chain_main
            .store()
            .get_block_index(&a2.hash())
            .unwrap()
            .unwrap()
            .is_on_main_chain
    );
}

#[test]
fn equivocation_detection_and_fraud_proof_verification() {
    let params = Network::Regtest.params();
    let chain = ChainManager::new(
        RedbStore::in_memory().unwrap(),
        ChainConfig::for_testing(params),
    );
    let plot_sk = SecretKey::generate();
    let miner_a = p2tr_key_path_commitment(&plot_sk.public_key(), None);
    let miner_b = p2tr_key_path_commitment(&SecretKey::generate().public_key(), None);

    let b0 = build_signed_block(BlockBuildInput {
        height: 0,
        prev_block_hash: Hash256::ZERO,
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![],
        miner_commitment: miner_a,
        fees: Amount::ZERO,
        params: &params,
    });
    chain.process_block(b0.clone()).unwrap();

    let h1_a = build_signed_block(BlockBuildInput {
        height: 1,
        prev_block_hash: b0.hash(),
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![],
        miner_commitment: miner_a,
        fees: Amount::ZERO,
        params: &params,
    });
    let h1_b = build_signed_block(BlockBuildInput {
        height: 1,
        prev_block_hash: b0.hash(),
        base_target: 1_000,
        plot_sk: &plot_sk,
        extra_txs: vec![],
        miner_commitment: miner_b,
        fees: Amount::ZERO,
        params: &params,
    });

    chain.process_block(h1_a.clone()).unwrap();
    let proof = chain
        .check_equivocation(&h1_b.header)
        .unwrap()
        .expect("equivocation detected");
    assert!(verify_equivocation_proof(&proof).is_ok());

    let mut invalid_proof = EquivocationProof {
        header_a: h1_a.header,
        header_b: h1_b.header,
    };
    invalid_proof.header_b.height = 2;
    assert!(verify_equivocation_proof(&invalid_proof).is_err());
}
