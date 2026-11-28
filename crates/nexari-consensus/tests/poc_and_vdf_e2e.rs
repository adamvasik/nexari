use nexari_consensus::{
    BlockAcceptStatus, ChainConfig, ChainManager, ConsensusError, block_subsidy,
};
use nexari_crypto::{ClassGroupVdf, SecretKey, merkle_root};
use nexari_poc::{
    INITIAL_BASE_TARGET, PlotFile, PlotId, derive_generation_signature, next_base_target,
    write_plot_file,
};
use nexari_primitives::{
    Block, BlockHeader, Hash256, HashDomain, Network, NetworkParams, Transaction, TxOut,
    VdfProofPayload,
};
use nexari_script::p2tr_key_path_commitment;
use nexari_storage::{ChainStore, RedbStore};
use tempfile::tempdir;

fn farm_next_block(
    parent: &BlockHeader,
    base_target: u64,
    plot: &PlotFile,
    farmer_sk: &SecretKey,
    vdf: &ClassGroupVdf,
    params: &NetworkParams,
) -> Block {
    let height = parent.height + 1;
    let gen_sig = derive_generation_signature(&parent.vdf.output, height);
    let matched = plot.scan_scoop(&gen_sig, base_target, 10_000).unwrap();
    let vdf_out = vdf.prove(&gen_sig, params.vdf_iterations_per_block);
    let miner_commit = p2tr_key_path_commitment(&farmer_sk.public_key(), None);

    let cb = Transaction::new_coinbase(
        height,
        vec![TxOut {
            value: block_subsidy(height, params),
            script_commitment: miner_commit,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );
    let mut header = BlockHeader {
        version: 1,
        height,
        timestamp: parent.timestamp + matched.effective_deadline.max(1),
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
    Block {
        header,
        transactions: vec![cb],
    }
}

#[test]
fn end_to_end_real_plot_vdf_and_poc_consensus() {
    let params = Network::Regtest.params();
    let vdf = ClassGroupVdf::for_network(Network::Regtest);
    let chain = ChainManager::new(RedbStore::in_memory().unwrap(), ChainConfig::new(params));

    let farmer_sk = SecretKey::generate();
    let plot_pubkey = farmer_sk.public_key();
    let plot_id = PlotId::derive(&plot_pubkey.0, &Hash256::ZERO);
    let miner_commit = p2tr_key_path_commitment(&plot_pubkey, None);

    let dir = tempdir().unwrap();
    let plot_path = dir.path().join("farmer.plot");
    write_plot_file(&plot_path, plot_id, 0, 8, Some(2)).unwrap();
    let plot = PlotFile::open(&plot_path).unwrap();

    let genesis_gen_sig = Hash256::domain_hash(HashDomain::PocChallenge, b"nexari-regtest-genesis");
    let genesis_vdf = vdf.prove(&genesis_gen_sig, params.vdf_iterations_per_block);
    let cb0 = Transaction::new_coinbase(
        0,
        vec![TxOut {
            value: block_subsidy(0, &params),
            script_commitment: miner_commit,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );
    let mut g_header = BlockHeader {
        version: 1,
        height: 0,
        timestamp: 1_700_000_000,
        prev_block_hash: Hash256::ZERO,
        tx_merkle_root: merkle_root(&[cb0.txid()]),
        witness_merkle_root: merkle_root(&[cb0.wtxid()]),
        utxo_commitment: Hash256::ZERO,
        base_target: INITIAL_BASE_TARGET,
        generation_signature: genesis_gen_sig,
        plot_id: plot_id.0,
        plot_pubkey: plot_pubkey.0,
        nonce: 0,
        scoop: [0u8; 64],
        commitment_bps: 10_000,
        vdf: VdfProofPayload {
            output: genesis_vdf.output,
            proof: genesis_vdf.proof,
            iterations: params.vdf_iterations_per_block,
        },
        signature: [0u8; 64],
    };
    g_header.signature = farmer_sk.sign(&g_header.signing_hash()).0;
    assert_eq!(
        chain
            .process_block(Block {
                header: g_header.clone(),
                transactions: vec![cb0],
            })
            .unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );

    let b1 = farm_next_block(
        &g_header,
        g_header.base_target,
        &plot,
        &farmer_sk,
        &vdf,
        &params,
    );

    // Tampered scoop must be rejected
    let mut bad_scoop = b1.clone();
    bad_scoop.header.scoop[0] ^= 0xFF;
    bad_scoop.header.signature = farmer_sk.sign(&bad_scoop.header.signing_hash()).0;
    assert!(matches!(
        chain.process_block(bad_scoop),
        Err(ConsensusError::InvalidConsensusProof(_))
    ));

    // Tampered VDF proof must be rejected
    let mut bad_vdf = b1.clone();
    let last_idx = bad_vdf.header.vdf.proof.len() - 1;
    bad_vdf.header.vdf.proof[last_idx] ^= 0x01;
    bad_vdf.header.signature = farmer_sk.sign(&bad_vdf.header.signing_hash()).0;
    assert!(matches!(
        chain.process_block(bad_vdf),
        Err(ConsensusError::InvalidConsensusProof(_))
    ));

    assert_eq!(
        chain.process_block(b1.clone()).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );

    let bt_2 = next_base_target(
        b1.header.base_target,
        b1.header.timestamp - g_header.timestamp,
        params.target_block_time_secs,
    );
    let b2 = farm_next_block(&b1.header, bt_2, &plot, &farmer_sk, &vdf, &params);
    assert_eq!(
        chain.process_block(b2.clone()).unwrap(),
        BlockAcceptStatus::ConnectedToTip
    );
    assert_eq!(chain.store().tip().unwrap(), Some((2, b2.hash())));
}
