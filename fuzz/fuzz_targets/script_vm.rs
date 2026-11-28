#![no_main]

use libfuzzer_sys::fuzz_target;
use nexari_primitives::{Amount, Hash256, OutPoint, Transaction, TxIn, TxOut, Witness};
use nexari_script::{EvalContext, Interpreter, MAX_INPUT_CU, Script};

fuzz_target!(|data: &[u8]| {
    let tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint::COINBASE,
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_nexa(1_000),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        }],
        lock_time: 0,
        witnesses: vec![Witness::default()],
    };
    let spent = vec![TxOut {
        value: Amount::from_nexa(2_000),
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
        block_timestamp: 1_700_000_000,
        cu_limit: MAX_INPUT_CU,
    };
    let _ = Interpreter::new().eval(&Script::new(data.to_vec()), Vec::new(), &ctx);
});
