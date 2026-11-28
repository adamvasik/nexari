//! Taproot / MAST witness dispatch and input spend verification (NIP-004).

use crate::opcode::KEY_PATH_SPEND_CU;
use crate::sighash::{SighashType, compute_sighash};
use crate::vm::{EvalContext, Interpreter, MAX_INPUT_CU, Script, ScriptError, VmExecution};
use nexari_crypto::{
    Ed25519Scheme, PublicKeyBytes, SignatureBytes, SignatureScheme, TapLeaf, TapProof,
    compute_output_commitment,
};
use nexari_primitives::{Hash256, Transaction, TxOut};

/// Witness tag byte indicating a Taproot key-path spend.
pub const WITNESS_TAG_KEY_PATH: u8 = 0x00;

/// Witness tag byte indicating a MAST script-path spend.
pub const WITNESS_TAG_SCRIPT_PATH: u8 = 0x01;

/// Verifies the unlocking witness for `tx.inputs[input_index]` against `spent_outputs[input_index]`.
pub fn verify_input_spend(
    tx: &Transaction,
    input_index: usize,
    spent_outputs: &[TxOut],
    block_height: u64,
    block_timestamp: u64,
) -> Result<VmExecution, ScriptError> {
    if input_index >= tx.inputs.len() || spent_outputs.len() != tx.inputs.len() {
        return Err(ScriptError::IntrospectionIndexOutOfBounds);
    }
    let witness = tx
        .witnesses
        .get(input_index)
        .ok_or(ScriptError::InvalidWitness)?;
    let tag_item = witness.items.first().ok_or(ScriptError::InvalidWitness)?;
    if tag_item.len() != 1 {
        return Err(ScriptError::InvalidWitness);
    }

    let spent_output = &spent_outputs[input_index];

    match tag_item[0] {
        WITNESS_TAG_KEY_PATH => {
            verify_key_path(tx, input_index, spent_outputs, spent_output, &witness.items)
        }
        WITNESS_TAG_SCRIPT_PATH => verify_script_path(
            tx,
            input_index,
            spent_outputs,
            spent_output,
            &witness.items,
            block_height,
            block_timestamp,
        ),
        _ => Err(ScriptError::InvalidWitness),
    }
}

fn verify_key_path(
    tx: &Transaction,
    input_index: usize,
    spent_outputs: &[TxOut],
    spent_output: &TxOut,
    items: &[Vec<u8>],
) -> Result<VmExecution, ScriptError> {
    if items.len() != 4 {
        return Err(ScriptError::InvalidWitness);
    }
    let pk_arr: [u8; 32] = items[1]
        .as_slice()
        .try_into()
        .map_err(|_| ScriptError::InvalidWitness)?;
    let internal_pubkey = PublicKeyBytes(pk_arr);

    let merkle_root = match items[2].len() {
        0 => None,
        32 => {
            let root_arr: [u8; 32] = items[2]
                .as_slice()
                .try_into()
                .map_err(|_| ScriptError::InvalidWitness)?;
            Some(Hash256::from_bytes(root_arr))
        }
        _ => return Err(ScriptError::InvalidWitness),
    };

    let expected_commitment = compute_output_commitment(&internal_pubkey, merkle_root);
    if expected_commitment != spent_output.script_commitment {
        return Err(ScriptError::VerifyFailed);
    }

    let sig_with_flag = &items[3];
    if sig_with_flag.len() != 65 {
        return Err(ScriptError::InvalidSignature);
    }
    let sighash_type = SighashType::from_byte(sig_with_flag[64])?;
    let digest = compute_sighash(
        tx,
        input_index,
        spent_outputs,
        spent_output.script_commitment,
        sighash_type,
    )?;

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_with_flag[..64]);
    Ed25519Scheme::verify(&internal_pubkey, &digest, &SignatureBytes(sig_arr))
        .map_err(|_| ScriptError::InvalidSignature)?;

    Ok(VmExecution {
        cu_used: KEY_PATH_SPEND_CU,
    })
}

fn verify_script_path(
    tx: &Transaction,
    input_index: usize,
    spent_outputs: &[TxOut],
    spent_output: &TxOut,
    items: &[Vec<u8>],
    block_height: u64,
    block_timestamp: u64,
) -> Result<VmExecution, ScriptError> {
    if items.len() < 5 {
        return Err(ScriptError::InvalidWitness);
    }

    let pk_arr: [u8; 32] = items[1]
        .as_slice()
        .try_into()
        .map_err(|_| ScriptError::InvalidWitness)?;
    let internal_pubkey = PublicKeyBytes(pk_arr);

    if items[2].len() != 1 {
        return Err(ScriptError::InvalidWitness);
    }
    let leaf_version = items[2][0];
    let leaf_script = items[3].clone();

    let packed_path = &items[4];
    if !packed_path.len().is_multiple_of(32) {
        return Err(ScriptError::InvalidWitness);
    }
    let mut merkle_path = Vec::with_capacity(packed_path.len() / 32);
    for chunk in packed_path.chunks_exact(32) {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(chunk);
        merkle_path.push(Hash256::from_bytes(arr));
    }

    let proof = TapProof {
        leaf: TapLeaf {
            version: leaf_version,
            script: leaf_script.clone(),
        },
        merkle_path,
    };
    let leaf_hash = proof.leaf.leaf_hash();
    let mast_root = proof.compute_merkle_root();
    let expected_commitment = compute_output_commitment(&internal_pubkey, Some(mast_root));
    if expected_commitment != spent_output.script_commitment {
        return Err(ScriptError::VerifyFailed);
    }

    let initial_stack = items[5..].to_vec();
    let ctx = EvalContext {
        tx,
        input_index,
        spent_outputs,
        active_bytecode_hash: leaf_hash,
        block_height,
        block_timestamp,
        cu_limit: MAX_INPUT_CU,
    };

    Interpreter::new().eval(&Script::new(leaf_script), initial_stack, &ctx)
}
