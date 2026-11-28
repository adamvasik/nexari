use nexari_crypto::{SecretKey, TapLeaf, TapTree, hash160};
use nexari_primitives::{
    Amount, AssetAmount, AssetId, Hash256, HashDomain, OutPoint, Transaction, TxIn, TxOut, Witness,
};
use nexari_script::builder::ScriptBuilder;
use nexari_script::opcode::Opcode;
use nexari_script::spend::verify_input_spend;
use nexari_script::templates::{
    build_script_path_witness, htlc_script, multisig_script, p2pkh_script,
    p2tr_key_path_commitment, plot_pool_nft_script, sign_p2tr_key_path, sign_script_input,
    vault_script,
};
use nexari_script::{EvalContext, Interpreter, MAX_INPUT_CU, ScriptError, SighashType};
use proptest::prelude::*;

fn dummy_prevout(seed: u8) -> OutPoint {
    OutPoint {
        txid: Hash256::from_bytes([seed; 32]),
        vout: 0,
    }
}

#[test]
fn p2tr_key_path_spend_succeeds_and_rejects_tamper() {
    let sk = SecretKey::generate();
    let pk = sk.public_key();
    let spent = TxOut {
        value: Amount::from_nex(10).unwrap(),
        script_commitment: p2tr_key_path_commitment(&pk, None),
        assets: Vec::new(),
        datum_hash: None,
    };

    let mut tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(1),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(9).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };

    let witness = sign_p2tr_key_path(
        &tx,
        0,
        std::slice::from_ref(&spent),
        &sk,
        None,
        SighashType::All,
    )
    .unwrap();
    tx.witnesses.push(witness);

    let exec = verify_input_spend(&tx, 0, std::slice::from_ref(&spent), 1, 1_700_000_000).unwrap();
    assert_eq!(exec.cu_used, 550);

    // Mutating an output breaks signature verification
    tx.outputs[0].value = Amount::from_nex(8).unwrap();
    assert_eq!(
        verify_input_spend(&tx, 0, &[spent], 1, 1_700_000_000),
        Err(ScriptError::InvalidSignature)
    );
}

#[test]
fn p2pkh_via_mast_script_path_spend() {
    let internal_pk = SecretKey::generate().public_key();
    let owner_sk = SecretKey::generate();
    let owner_pubkey = owner_sk.public_key();
    let pk_hash = hash160(&owner_pubkey.0);

    let leaf_script = p2pkh_script(&pk_hash);
    let (mast_root, proofs) =
        TapTree::build(vec![TapLeaf::v1(leaf_script.as_bytes().to_vec())]).unwrap();
    let commitment = p2tr_key_path_commitment(&internal_pk, Some(mast_root));

    let spent = TxOut {
        value: Amount::from_nex(5).unwrap(),
        script_commitment: commitment,
        assets: Vec::new(),
        datum_hash: None,
    };

    let mut tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(2),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(4).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };

    let sig = sign_script_input(
        &tx,
        0,
        std::slice::from_ref(&spent),
        &owner_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    tx.witnesses.push(build_script_path_witness(
        &internal_pk,
        &proofs[0],
        vec![sig, owner_pubkey.0.to_vec()],
    ));

    let exec = verify_input_spend(&tx, 0, &[spent], 10, 1_700_000_000).unwrap();
    assert!(exec.cu_used > 500 && exec.cu_used < MAX_INPUT_CU);
}

#[test]
fn multisig_2_of_3_via_mast() {
    let internal_pk = SecretKey::generate().public_key();
    let sk1 = SecretKey::generate();
    let sk2 = SecretKey::generate();
    let sk3 = SecretKey::generate();

    let script = multisig_script(2, &[sk1.public_key(), sk2.public_key(), sk3.public_key()]);
    let (mast_root, proofs) =
        TapTree::build(vec![TapLeaf::v1(script.as_bytes().to_vec())]).unwrap();
    let spent = TxOut {
        value: Amount::from_nex(12).unwrap(),
        script_commitment: p2tr_key_path_commitment(&internal_pk, Some(mast_root)),
        assets: Vec::new(),
        datum_hash: None,
    };

    let mut tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(3),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(11).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };

    // Sign with keys 1 and 3 (non-adjacent subset)
    let s1 = sign_script_input(
        &tx,
        0,
        std::slice::from_ref(&spent),
        &sk1,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    let s3 = sign_script_input(
        &tx,
        0,
        std::slice::from_ref(&spent),
        &sk3,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();

    tx.witnesses.push(build_script_path_witness(
        &internal_pk,
        &proofs[0],
        vec![s1, s3],
    ));
    assert!(verify_input_spend(&tx, 0, &[spent], 10, 1_700_000_000).is_ok());
}

#[test]
#[allow(clippy::too_many_lines)]
fn htlc_claim_and_refund_paths() {
    let internal_pk = SecretKey::generate().public_key();
    let recipient_sk = SecretKey::generate();
    let refund_sk = SecretKey::generate();
    let secret = b"nexari-atomic-swap-preimage";
    let secret_hash = Hash256::from_bytes(*blake3::hash(secret).as_bytes());

    let script = htlc_script(
        &secret_hash,
        &recipient_sk.public_key(),
        &refund_sk.public_key(),
        500,
    );
    let (mast_root, proofs) =
        TapTree::build(vec![TapLeaf::v1(script.as_bytes().to_vec())]).unwrap();
    let spent = TxOut {
        value: Amount::from_nex(20).unwrap(),
        script_commitment: p2tr_key_path_commitment(&internal_pk, Some(mast_root)),
        assets: Vec::new(),
        datum_hash: None,
    };

    // Claim path with preimage
    let mut claim_tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(4),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(19).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    let rec_sig = sign_script_input(
        &claim_tx,
        0,
        std::slice::from_ref(&spent),
        &recipient_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    claim_tx.witnesses.push(build_script_path_witness(
        &internal_pk,
        &proofs[0],
        vec![rec_sig, secret.to_vec(), vec![1]],
    ));
    assert!(
        verify_input_spend(
            &claim_tx,
            0,
            std::slice::from_ref(&spent),
            100,
            1_700_000_000
        )
        .is_ok()
    );

    // Refund path before locktime fails, at locktime succeeds
    let mut refund_tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(4),
            sequence: u32::MAX - 1,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(19).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 499,
        witnesses: Vec::new(),
    };
    let refund_sig = sign_script_input(
        &refund_tx,
        0,
        std::slice::from_ref(&spent),
        &refund_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    refund_tx.witnesses.push(build_script_path_witness(
        &internal_pk,
        &proofs[0],
        vec![refund_sig.clone(), Vec::new()],
    ));
    assert_eq!(
        verify_input_spend(
            &refund_tx,
            0,
            std::slice::from_ref(&spent),
            499,
            1_700_000_000
        ),
        Err(ScriptError::LockTimeNotSatisfied)
    );

    refund_tx.lock_time = 500;
    let ref_sig_500 = sign_script_input(
        &refund_tx,
        0,
        std::slice::from_ref(&spent),
        &refund_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    refund_tx.witnesses[0] =
        build_script_path_witness(&internal_pk, &proofs[0], vec![ref_sig_500, Vec::new()]);
    assert!(verify_input_spend(&refund_tx, 0, &[spent], 500, 1_700_000_000).is_ok());
}

#[test]
fn vault_hot_delay_and_cold_clawback() {
    let internal_pk = SecretKey::generate().public_key();
    let hot_sk = SecretKey::generate();
    let cold_sk = SecretKey::generate();
    let script = vault_script(&hot_sk.public_key(), &cold_sk.public_key(), 144);
    let (mast_root, proofs) =
        TapTree::build(vec![TapLeaf::v1(script.as_bytes().to_vec())]).unwrap();

    let spent = TxOut {
        value: Amount::from_nex(100).unwrap(),
        script_commitment: p2tr_key_path_commitment(&internal_pk, Some(mast_root)),
        assets: Vec::new(),
        datum_hash: None,
    };

    // Hot path with insufficient sequence delay fails
    let mut tx_early = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(5),
            sequence: 100,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nex(99).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    let hot_sig = sign_script_input(
        &tx_early,
        0,
        std::slice::from_ref(&spent),
        &hot_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    tx_early.witnesses.push(build_script_path_witness(
        &internal_pk,
        &proofs[0],
        vec![hot_sig, vec![1]],
    ));
    assert_eq!(
        verify_input_spend(
            &tx_early,
            0,
            std::slice::from_ref(&spent),
            200,
            1_700_000_000
        ),
        Err(ScriptError::SequenceNotSatisfied)
    );

    // Cold clawback succeeds immediately regardless of sequence delay
    let cold_sig = sign_script_input(
        &tx_early,
        0,
        std::slice::from_ref(&spent),
        &cold_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    tx_early.witnesses[0] =
        build_script_path_witness(&internal_pk, &proofs[0], vec![cold_sig, Vec::new()]);
    assert!(verify_input_spend(&tx_early, 0, &[spent], 200, 1_700_000_000).is_ok());
}

#[test]
fn plot_pool_nft_covenant_enforces_continuity_and_asset() {
    let internal_pk = SecretKey::generate().public_key();
    let farmer_sk = SecretKey::generate();
    let nft_id = AssetId(Hash256::domain_hash(HashDomain::PlotId, b"plot-nft-001"));

    let script = plot_pool_nft_script(&farmer_sk.public_key(), &nft_id);
    let (mast_root, proofs) =
        TapTree::build(vec![TapLeaf::v1(script.as_bytes().to_vec())]).unwrap();
    let commitment = p2tr_key_path_commitment(&internal_pk, Some(mast_root));

    let spent = TxOut {
        value: Amount::from_nexa(10_000),
        script_commitment: commitment,
        assets: vec![AssetAmount {
            asset_id: nft_id,
            amount: 1,
        }],
        datum_hash: Some(Hash256::ZERO),
    };

    // Valid pool reassignment updates datum_hash while preserving covenant + NFT
    let mut tx_ok = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(6),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nexa(10_000),
            script_commitment: commitment,
            assets: vec![AssetAmount {
                asset_id: nft_id,
                amount: 1,
            }],
            datum_hash: Some(Hash256::from_bytes([0x42; 32])),
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    let sig_ok = sign_script_input(
        &tx_ok,
        0,
        std::slice::from_ref(&spent),
        &farmer_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    tx_ok.witnesses.push(build_script_path_witness(
        &internal_pk,
        &proofs[0],
        vec![sig_ok],
    ));
    assert!(verify_input_spend(&tx_ok, 0, std::slice::from_ref(&spent), 50, 1_700_000_000).is_ok());

    // Attempting to break covenant script_commitment fails
    let mut tx_bad_commit = tx_ok.clone();
    tx_bad_commit.outputs[0].script_commitment = Hash256::ZERO;
    let sig_bad_commit = sign_script_input(
        &tx_bad_commit,
        0,
        std::slice::from_ref(&spent),
        &farmer_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    tx_bad_commit.witnesses[0] =
        build_script_path_witness(&internal_pk, &proofs[0], vec![sig_bad_commit]);
    assert_eq!(
        verify_input_spend(
            &tx_bad_commit,
            0,
            std::slice::from_ref(&spent),
            50,
            1_700_000_000
        ),
        Err(ScriptError::VerifyFailed)
    );

    // Attempting to steal/drop the NFT asset fails
    let mut tx_missing_nft = tx_ok;
    tx_missing_nft.outputs[0].assets.clear();
    let sig_missing = sign_script_input(
        &tx_missing_nft,
        0,
        std::slice::from_ref(&spent),
        &farmer_sk,
        &proofs[0],
        SighashType::All,
    )
    .unwrap();
    tx_missing_nft.witnesses[0] =
        build_script_path_witness(&internal_pk, &proofs[0], vec![sig_missing]);
    assert_eq!(
        verify_input_spend(&tx_missing_nft, 0, &[spent], 50, 1_700_000_000),
        Err(ScriptError::IntrospectionIndexOutOfBounds)
    );
}

#[test]
fn compute_unit_limit_halts_dos_script() {
    let mut raw = Vec::with_capacity(200);
    for _ in 0..199 {
        raw.push(Opcode::OpNop as u8);
    }
    raw.push(Opcode::Op1 as u8);
    let script = ScriptBuilder::new().build();
    let _ = script;
    let heavy_script = nexari_script::Script::new(raw);

    let tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: dummy_prevout(7),
            sequence: u32::MAX,
        }],
        outputs: Vec::new(),
        lock_time: 0,
        witnesses: vec![Witness::default()],
    };
    let spent = vec![TxOut {
        value: Amount::from_nex(1).unwrap(),
        script_commitment: Hash256::ZERO,
        assets: Vec::new(),
        datum_hash: None,
    }];
    let ctx = EvalContext {
        tx: &tx,
        input_index: 0,
        spent_outputs: &spent,
        active_bytecode_hash: Hash256::ZERO,
        block_height: 1,
        block_timestamp: 0,
        cu_limit: 50,
    };
    assert_eq!(
        Interpreter::new().eval(&heavy_script, Vec::new(), &ctx),
        Err(ScriptError::ComputeLimitExceeded)
    );
}

proptest! {
    #[test]
    fn prop_random_bytecode_never_panics(bytecode in proptest::collection::vec(any::<u8>(), 0..512)) {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prevout: dummy_prevout(9),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                value: Amount::from_nex(1).unwrap(),
                script_commitment: Hash256::ZERO,
                assets: Vec::new(),
                datum_hash: None,
            }],
            lock_time: 0,
            witnesses: vec![Witness::default()],
        };
        let spent = vec![TxOut {
            value: Amount::from_nex(1).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }];
        let ctx = EvalContext {
            tx: &tx,
            input_index: 0,
            spent_outputs: &spent,
            active_bytecode_hash: Hash256::ZERO,
            block_height: 1,
            block_timestamp: 0,
            cu_limit: MAX_INPUT_CU,
        };
        let _ = Interpreter::new().eval(&nexari_script::Script::new(bytecode), Vec::new(), &ctx);
    }
}
