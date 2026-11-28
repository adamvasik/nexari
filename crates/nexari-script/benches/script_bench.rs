#![forbid(unsafe_code)]
//! `Criterion` benchmarks for `NexLang` compilation, static analysis, and `NexScript` VM evaluation.

use criterion::{Criterion, criterion_group, criterion_main};
use nexari_crypto::{SecretKey, hash160};
use nexari_primitives::{Amount, Hash256, OutPoint, Transaction, TxIn, TxOut};
use nexari_script::{
    EvalContext, Interpreter, MAX_INPUT_CU, SighashType, analyze_script, compile_contract,
    sign_p2tr_key_path,
};
use std::collections::HashMap;
use std::hint::black_box;

fn bench_script(c: &mut Criterion) {
    let sk = SecretKey::from_bytes([0x22u8; 32]);
    let pub_key = sk.public_key();
    let pkh = hex::encode(hash160(&pub_key.0));
    let source = r"
        contract BenchP2PKH(bytes20 owner_hash) {
            spend unlock(sig s, pubkey pk) {
                require(hash160(pk) == owner_hash);
                require(checksig(s, pk));
            }
        }
    ";
    let args = HashMap::from([("owner_hash".to_owned(), pkh)]);
    let compiled = compile_contract(source, &args).expect("compile");
    let script = &compiled.branches[0].script;

    c.bench_function("nexlang_compile_p2pkh", |b| {
        b.iter(|| black_box(compile_contract(black_box(source), black_box(&args))));
    });
    c.bench_function("script_analyze_p2pkh", |b| {
        b.iter(|| black_box(analyze_script(black_box(script))));
    });

    let spent = vec![TxOut {
        value: Amount::from_nexa(1_000_000),
        script_commitment: compiled.script_commitment,
        assets: Vec::new(),
        datum_hash: None,
    }];
    let tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: Hash256([0x11u8; 32]),
                vout: 0,
            },
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nexa(990_000),
            script_commitment: compiled.script_commitment,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    let witness = sign_p2tr_key_path(&tx, 0, &spent, &sk, None, SighashType::All).expect("sign");
    let sig_item = witness.items[3].clone();
    let interp = Interpreter::new();

    c.bench_function("script_vm_p2pkh_eval", |b| {
        let ctx = EvalContext {
            tx: &tx,
            input_index: 0,
            spent_outputs: &spent,
            active_bytecode_hash: compiled.branches[0].leaf_hash,
            block_height: 10,
            block_timestamp: 1_735_689_650,
            cu_limit: MAX_INPUT_CU,
        };
        b.iter(|| {
            black_box(interp.eval(
                black_box(script),
                vec![sig_item.clone(), pub_key.0.to_vec()],
                black_box(&ctx),
            ))
        });
    });
}

criterion_group!(benches, bench_script);
criterion_main!(benches);
