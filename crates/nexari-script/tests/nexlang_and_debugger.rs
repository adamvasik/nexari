#![forbid(unsafe_code)]

use nexari_crypto::{SecretKey, TapTree, hash160};
use nexari_primitives::{Amount, Hash256, OutPoint, Transaction, TxIn, TxOut};
use nexari_script::{
    EvalContext, MAX_INPUT_CU, SighashType, analyze_script, build_script_path_witness,
    compile_contract, debug_script, disassemble_script, sign_script_input, verify_input_spend,
};
use std::collections::HashMap;

fn sample_tx_and_spent(
    commit: Hash256,
    out_value: u64,
    sequence: u32,
) -> (Transaction, Vec<TxOut>) {
    let spent = vec![TxOut {
        value: Amount::from_nexa(2_000_000),
        script_commitment: commit,
        assets: Vec::new(),
        datum_hash: None,
    }];
    let tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: Hash256([0x12u8; 32]),
                vout: 0,
            },
            sequence,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nexa(out_value),
            script_commitment: Hash256([0x34u8; 32]),
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    (tx, spent)
}

#[test]
fn compile_and_execute_nexlang_p2pkh_with_debugger() {
    let sk = SecretKey::from_bytes([0x55u8; 32]);
    let pub_key = sk.public_key();
    let pkh = hash160(&pub_key.0);

    let source = r"
        contract PayToPubKeyHash(bytes20 owner_hash) {
            spend unlock(sig user_sig, pubkey user_pk) {
                require(hash160(user_pk) == owner_hash);
                require(checksig(user_sig, user_pk));
            }
        }
    ";
    let args = HashMap::from([("owner_hash".to_owned(), hex::encode(pkh))]);
    let contract = compile_contract(source, &args).expect("compile p2pkh");
    assert_eq!(contract.branches.len(), 1);
    assert!(contract.branches[0].analysis.checks_signatures);

    let leaves = vec![nexari_crypto::TapLeaf::v1(
        contract.branches[0].script.0.clone(),
    )];
    let (tree_root, proofs) = TapTree::build(leaves).expect("taptree");
    let proof = &proofs[0];

    let dummy_pk = SecretKey::from_bytes([0x01u8; 32]).public_key();
    let commitment = nexari_crypto::compute_output_commitment(&dummy_pk, Some(tree_root));
    let (mut tx, spent) = sample_tx_and_spent(commitment, 1_900_000, u32::MAX);

    let sig = sign_script_input(&tx, 0, &spent, &sk, proof, SighashType::All).expect("sign");
    let witness = build_script_path_witness(&dummy_pk, proof, vec![sig, pub_key.0.to_vec()]);
    tx.witnesses = vec![witness];

    verify_input_spend(&tx, 0, &spent, 10, 1_735_690_000).expect("p2pkh spend passes");

    let trace = debug_script(
        &contract.branches[0].script,
        vec![tx.witnesses[0].items[5].clone(), pub_key.0.to_vec()],
        &EvalContext {
            tx: &tx,
            input_index: 0,
            spent_outputs: &spent,
            active_bytecode_hash: proof.leaf.leaf_hash(),
            block_height: 10,
            block_timestamp: 1_735_690_000,
            cu_limit: MAX_INPUT_CU,
        },
    );
    assert!(trace.outcome.is_ok());
    assert_ne!(trace.steps, Vec::new());
}

#[test]
fn compile_and_execute_nexlang_vault_and_covenant() {
    let hot_sk = SecretKey::from_bytes([0x66u8; 32]);
    let hot_pub = hot_sk.public_key();
    let cold_sk = SecretKey::from_bytes([0x77u8; 32]);
    let cold_pub = cold_sk.public_key();

    let source = r"
        contract DelayedVault(pubkey hot_key, pubkey cold_key, int delay, int min_out) {
            spend hot_withdraw(sig s) {
                require(csv(delay));
                require(output_value(0) >= min_out);
                require(checksig(s, hot_key));
            }
            spend cold_clawback(sig s) {
                require(checksig(s, cold_key));
            }
        }
    ";
    let args = HashMap::from([
        ("hot_key".to_owned(), hex::encode(hot_pub.0)),
        ("cold_key".to_owned(), hex::encode(cold_pub.0)),
        ("delay".to_owned(), "10".to_owned()),
        ("min_out".to_owned(), "1500000".to_owned()),
    ]);
    let contract = compile_contract(source, &args).expect("compile vault");
    assert_eq!(contract.branches.len(), 2);
    assert!(contract.branches[0].analysis.uses_timelocks);
    assert!(contract.branches[0].analysis.uses_introspection);

    let disasm = disassemble_script(&contract.branches[0].script).expect("disassemble");
    assert_ne!(disasm, Vec::<String>::new());
    let report = analyze_script(&contract.branches[1].script).expect("analyze");
    assert!(report.checks_signatures);

    let leaves: Vec<_> = contract
        .branches
        .iter()
        .map(|b| nexari_crypto::TapLeaf::v1(b.script.0.clone()))
        .collect();
    let (tree_root, proofs) = TapTree::build(leaves).expect("taptree");
    let hot_proof = &proofs[0];
    let cold_proof = &proofs[1];

    let internal_pub = cold_pub;
    let commit = nexari_crypto::compute_output_commitment(&internal_pub, Some(tree_root));

    // Hot withdrawal blocked if CSV < 10
    let (mut bad_seq_tx, spent) = sample_tx_and_spent(commit, 1_600_000, 5);
    let sig_bad = sign_script_input(&bad_seq_tx, 0, &spent, &hot_sk, hot_proof, SighashType::All)
        .expect("sign");
    bad_seq_tx.witnesses = vec![build_script_path_witness(
        &internal_pub,
        hot_proof,
        vec![sig_bad],
    )];
    assert!(verify_input_spend(&bad_seq_tx, 0, &spent, 50, 1_735_690_000).is_err());

    // Hot withdrawal blocked if output_value(0) < min_out (1_500_000)
    let (mut bad_val_tx, _) = sample_tx_and_spent(commit, 1_200_000, 10);
    let sig_val = sign_script_input(&bad_val_tx, 0, &spent, &hot_sk, hot_proof, SighashType::All)
        .expect("sign");
    bad_val_tx.witnesses = vec![build_script_path_witness(
        &internal_pub,
        hot_proof,
        vec![sig_val],
    )];
    assert!(verify_input_spend(&bad_val_tx, 0, &spent, 50, 1_735_690_000).is_err());

    // Valid hot withdrawal
    let (mut ok_hot_tx, _) = sample_tx_and_spent(commit, 1_600_000, 10);
    let sig_hot = sign_script_input(&ok_hot_tx, 0, &spent, &hot_sk, hot_proof, SighashType::All)
        .expect("sign");
    ok_hot_tx.witnesses = vec![build_script_path_witness(
        &internal_pub,
        hot_proof,
        vec![sig_hot],
    )];
    verify_input_spend(&ok_hot_tx, 0, &spent, 50, 1_735_690_000).expect("valid hot withdraw");

    // Immediate cold clawback succeeds even with sequence MAX and any output value
    let (mut ok_cold_tx, _) = sample_tx_and_spent(commit, 100_000, u32::MAX);
    let sig_cold = sign_script_input(
        &ok_cold_tx,
        0,
        &spent,
        &cold_sk,
        cold_proof,
        SighashType::All,
    )
    .expect("sign");
    ok_cold_tx.witnesses = vec![build_script_path_witness(
        &internal_pub,
        cold_proof,
        vec![sig_cold],
    )];
    verify_input_spend(&ok_cold_tx, 0, &spent, 50, 1_735_690_000).expect("valid cold clawback");
}
