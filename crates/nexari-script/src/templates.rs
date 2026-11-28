//! Standard `NexScript` contract templates and Taproot/MAST witness helpers (NIP-004).

use crate::builder::ScriptBuilder;
use crate::opcode::Opcode;
use crate::sighash::{SighashType, compute_sighash};
use crate::spend::{WITNESS_TAG_KEY_PATH, WITNESS_TAG_SCRIPT_PATH};
use crate::vm::{Script, ScriptError};
use nexari_crypto::{PublicKeyBytes, SecretKey, TapProof, compute_output_commitment};
use nexari_primitives::{AssetId, Hash256, Transaction, TxOut, Witness};

/// Computes a Taproot key-path `script_commitment` for `internal_pubkey` and optional `merkle_root`.
pub fn p2tr_key_path_commitment(
    internal_pubkey: &PublicKeyBytes,
    merkle_root: Option<Hash256>,
) -> Hash256 {
    compute_output_commitment(internal_pubkey, merkle_root)
}

/// Signs a transaction input spending a Taproot key-path commitment.
pub fn sign_p2tr_key_path(
    tx: &Transaction,
    input_index: usize,
    spent_outputs: &[TxOut],
    secret_key: &SecretKey,
    merkle_root: Option<Hash256>,
    sighash_type: SighashType,
) -> Result<Witness, ScriptError> {
    if input_index >= spent_outputs.len() {
        return Err(ScriptError::IntrospectionIndexOutOfBounds);
    }
    let pk = secret_key.public_key();
    let commitment = compute_output_commitment(&pk, merkle_root);
    let digest = compute_sighash(tx, input_index, spent_outputs, commitment, sighash_type)?;
    let sig = secret_key.sign(&digest);

    let mut sig_with_flag = Vec::with_capacity(65);
    sig_with_flag.extend_from_slice(&sig.0);
    sig_with_flag.push(sighash_type.to_byte());

    let root_bytes = merkle_root.map_or_else(Vec::new, |r| r.as_bytes().to_vec());

    Ok(Witness {
        items: vec![
            vec![WITNESS_TAG_KEY_PATH],
            pk.0.to_vec(),
            root_bytes,
            sig_with_flag,
        ],
    })
}

/// Signs a digest for a script-path leaf execution (`64`-byte sig + `1`-byte `SighashType`).
pub fn sign_script_input(
    tx: &Transaction,
    input_index: usize,
    spent_outputs: &[TxOut],
    secret_key: &SecretKey,
    proof: &TapProof,
    sighash_type: SighashType,
) -> Result<Vec<u8>, ScriptError> {
    let digest = compute_sighash(
        tx,
        input_index,
        spent_outputs,
        proof.leaf.leaf_hash(),
        sighash_type,
    )?;
    let sig = secret_key.sign(&digest);
    let mut out = Vec::with_capacity(65);
    out.extend_from_slice(&sig.0);
    out.push(sighash_type.to_byte());
    Ok(out)
}

/// Builds a MAST script-path [`Witness`] wrapping `proof` and `script_args`.
pub fn build_script_path_witness(
    internal_pubkey: &PublicKeyBytes,
    proof: &TapProof,
    script_args: Vec<Vec<u8>>,
) -> Witness {
    let mut packed_path = Vec::with_capacity(proof.merkle_path.len() * 32);
    for node in &proof.merkle_path {
        packed_path.extend_from_slice(node.as_bytes());
    }
    let mut items = vec![
        vec![WITNESS_TAG_SCRIPT_PATH],
        internal_pubkey.0.to_vec(),
        vec![proof.leaf.version],
        proof.leaf.script.clone(),
        packed_path,
    ];
    items.extend(script_args);
    Witness { items }
}

/// Standard `P2PKH` lock script: `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2pkh_script(pubkey_hash160: &[u8; 20]) -> Script {
    ScriptBuilder::new()
        .push_op(Opcode::OpDup)
        .push_op(Opcode::OpHash160)
        .push_data(pubkey_hash160)
        .expect("20 bytes fits")
        .push_op(Opcode::OpEqualVerify)
        .push_op(Opcode::OpCheckSig)
        .build()
}

/// Standard `m-of-n` threshold multisig lock script.
pub fn multisig_script(threshold: u8, pubkeys: &[PublicKeyBytes]) -> Script {
    let mut b = ScriptBuilder::new().push_int(i64::from(threshold));
    for pk in pubkeys {
        b = b.push_data(&pk.0).expect("32 bytes fits");
    }
    b = b.push_int(i64::try_from(pubkeys.len()).expect("pubkeys len fits in i64"));
    b.push_op(Opcode::OpCheckMultiSig).build()
}

/// Hash Time-Locked Contract (`HTLC`):
/// - Branch 1 (`OP_1` selector): `<sig> <preimage> OP_1` -> `BLAKE3(preimage) == secret_hash && recipient_sig`
/// - Branch 2 (`OP_0` selector): `<sig> OP_0` -> `CLTV >= locktime && refund_sig`
pub fn htlc_script(
    secret_blake3_hash: &Hash256,
    recipient_pubkey: &PublicKeyBytes,
    refund_pubkey: &PublicKeyBytes,
    locktime: u32,
) -> Script {
    ScriptBuilder::new()
        .push_op(Opcode::OpIf)
        .push_op(Opcode::OpBlake3)
        .push_data(secret_blake3_hash.as_bytes())
        .expect("32 bytes fits")
        .push_op(Opcode::OpEqualVerify)
        .push_data(&recipient_pubkey.0)
        .expect("32 bytes fits")
        .push_op(Opcode::OpCheckSig)
        .push_op(Opcode::OpElse)
        .push_int(i64::from(locktime))
        .push_op(Opcode::OpCheckLockTimeVerify)
        .push_op(Opcode::OpDrop)
        .push_data(&refund_pubkey.0)
        .expect("32 bytes fits")
        .push_op(Opcode::OpCheckSig)
        .push_op(Opcode::OpEndIf)
        .build()
}

/// Time-delayed security vault script:
/// - Branch 1 (`OP_1` selector): Hot withdrawal after `delay_blocks` (`OP_CSV`)
/// - Branch 2 (`OP_0` selector): Immediate cold-key clawback
pub fn vault_script(
    hot_pubkey: &PublicKeyBytes,
    cold_pubkey: &PublicKeyBytes,
    delay_blocks: u16,
) -> Script {
    ScriptBuilder::new()
        .push_op(Opcode::OpIf)
        .push_int(i64::from(delay_blocks))
        .push_op(Opcode::OpCheckSequenceVerify)
        .push_op(Opcode::OpDrop)
        .push_data(&hot_pubkey.0)
        .expect("32 bytes fits")
        .push_op(Opcode::OpCheckSig)
        .push_op(Opcode::OpElse)
        .push_data(&cold_pubkey.0)
        .expect("32 bytes fits")
        .push_op(Opcode::OpCheckSig)
        .push_op(Opcode::OpEndIf)
        .build()
}

/// Non-custodial `PlotPoolNFT` covenant script (NIP-002 / NIP-004):
/// Enforces that spending the Plot-NFT UTXO:
/// 1. Preserves the exact same `script_commitment` on `tx.outputs[0]` (covenant continuity),
/// 2. Preserves the singleton `pool_nft_asset_id` at `tx.outputs[0].assets[0]` with amount `1`,
/// 3. Carries a valid `Ed25519` signature from `farmer_owner_pubkey`.
pub fn plot_pool_nft_script(
    farmer_owner_pubkey: &PublicKeyBytes,
    pool_nft_asset_id: &AssetId,
) -> Script {
    ScriptBuilder::new()
        .push_op(Opcode::OpInputIndex)
        .push_op(Opcode::OpInputScriptHash)
        .push_op(Opcode::Op0)
        .push_op(Opcode::OpOutputScriptHash)
        .push_op(Opcode::OpEqualVerify)
        .push_op(Opcode::Op0)
        .push_op(Opcode::Op0)
        .push_op(Opcode::OpOutputAssetId)
        .push_data(pool_nft_asset_id.0.as_bytes())
        .expect("32 bytes fits")
        .push_op(Opcode::OpEqualVerify)
        .push_op(Opcode::Op0)
        .push_op(Opcode::Op0)
        .push_op(Opcode::OpOutputAssetAmount)
        .push_op(Opcode::Op1)
        .push_op(Opcode::OpNumEqualVerify)
        .push_data(&farmer_owner_pubkey.0)
        .expect("32 bytes fits")
        .push_op(Opcode::OpCheckSig)
        .build()
}
