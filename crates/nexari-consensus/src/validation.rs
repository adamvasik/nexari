//! Stateless block validation and stateful transaction validation.

use crate::ConsensusError;
use nexari_crypto::{Ed25519Scheme, PublicKeyBytes, SignatureBytes, SignatureScheme, merkle_root};
use nexari_poc::{MAX_COMMITMENT_BPS, MIN_COMMITMENT_BPS};
use nexari_primitives::{Amount, AssetId, Block, MAX_BLOCK_TXS, OutPoint, Transaction, TxOut};
use nexari_script::{MAX_TX_CU, verify_input_spend};
use nexari_storage::{ChainStore, UtxoEntry};
use std::collections::{BTreeMap, HashSet};

/// Output of validating a single non-coinbase transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedTx {
    /// Transaction fee (`sum(inputs) - sum(outputs)`).
    pub fee: Amount,
    /// Total `NexScript` Compute Units consumed across all inputs.
    pub cu_used: u64,
}

/// Read-only UTXO view abstraction used during transaction and block validation.
pub trait UtxoLookup {
    /// Looks up `outpoint` in the current UTXO state.
    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, ConsensusError>;
}

/// Adapter exposing any [`ChainStore`] as a [`UtxoLookup`].
#[derive(Debug, Clone, Copy)]
pub struct StoreUtxoView<'a, S: ChainStore>(pub &'a S);

impl<S: ChainStore> UtxoLookup for StoreUtxoView<'_, S> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, ConsensusError> {
        Ok(self.0.get_utxo(outpoint)?)
    }
}

/// Validates structural invariants, Merkle roots, `NexPoC` bounds, and optional header signature.
pub fn validate_block_stateless(
    block: &Block,
    verify_header_signature: bool,
) -> Result<(), ConsensusError> {
    if block.transactions.is_empty() {
        return Err(ConsensusError::InvalidBlock(
            "block has no transactions".to_owned(),
        ));
    }
    if block.transactions.len() > MAX_BLOCK_TXS {
        return Err(ConsensusError::InvalidBlock(
            "block exceeds MAX_BLOCK_TXS".to_owned(),
        ));
    }
    if !block.transactions[0].is_coinbase() {
        return Err(ConsensusError::InvalidBlock(
            "first transaction must be coinbase".to_owned(),
        ));
    }
    if block.transactions[0].outputs.is_empty() {
        return Err(ConsensusError::InvalidBlock(
            "coinbase transaction must have at least one output".to_owned(),
        ));
    }

    let mut seen_txids = HashSet::with_capacity(block.transactions.len());
    let mut txids = Vec::with_capacity(block.transactions.len());
    let mut wtxids = Vec::with_capacity(block.transactions.len());

    for (idx, tx) in block.transactions.iter().enumerate() {
        if idx > 0 && tx.is_coinbase() {
            return Err(ConsensusError::InvalidBlock(
                "non-coinbase slot contains coinbase transaction".to_owned(),
            ));
        }
        for out in &tx.outputs {
            for asset in &out.assets {
                if asset.amount == 0 {
                    return Err(ConsensusError::InvalidBlock(
                        "output contains zero-amount asset entry".to_owned(),
                    ));
                }
            }
        }
        let txid = tx.txid();
        if !seen_txids.insert(txid) {
            return Err(ConsensusError::InvalidBlock(format!(
                "duplicate transaction {txid} in block"
            )));
        }
        txids.push(txid);
        wtxids.push(tx.wtxid());
    }

    if block.header.tx_merkle_root != merkle_root(&txids) {
        return Err(ConsensusError::InvalidBlock(
            "tx_merkle_root mismatch".to_owned(),
        ));
    }
    if block.header.witness_merkle_root != merkle_root(&wtxids) {
        return Err(ConsensusError::InvalidBlock(
            "witness_merkle_root mismatch".to_owned(),
        ));
    }
    if block.header.base_target == 0 {
        return Err(ConsensusError::InvalidConsensusProof(
            "base_target must be non-zero".to_owned(),
        ));
    }
    if block.header.commitment_bps < MIN_COMMITMENT_BPS
        || block.header.commitment_bps > MAX_COMMITMENT_BPS
    {
        return Err(ConsensusError::InvalidConsensusProof(format!(
            "commitment_bps {} out of range [{MIN_COMMITMENT_BPS}, {MAX_COMMITMENT_BPS}]",
            block.header.commitment_bps
        )));
    }

    if verify_header_signature {
        let pk = PublicKeyBytes(block.header.plot_pubkey);
        let sig = SignatureBytes(block.header.signature);
        Ed25519Scheme::verify(&pk, &block.header.signing_hash(), &sig).map_err(|_| {
            ConsensusError::InvalidConsensusProof("invalid block header signature".to_owned())
        })?;
    }

    Ok(())
}

/// Performs full consensus validation on a single non-coinbase transaction.
pub fn validate_transaction(
    tx: &Transaction,
    height: u64,
    timestamp: u64,
    coinbase_maturity: u64,
    utxos: &impl UtxoLookup,
) -> Result<ValidatedTx, ConsensusError> {
    if tx.is_coinbase() {
        return Err(ConsensusError::InvalidTransaction(
            "coinbase transaction is not valid in transaction context".to_owned(),
        ));
    }
    if tx.inputs.is_empty() {
        return Err(ConsensusError::InvalidTransaction(
            "transaction has no inputs".to_owned(),
        ));
    }
    if tx.outputs.is_empty() {
        return Err(ConsensusError::InvalidTransaction(
            "transaction has no outputs".to_owned(),
        ));
    }
    if tx.witnesses.len() != tx.inputs.len() {
        return Err(ConsensusError::InvalidTransaction(
            "witness count does not match input count".to_owned(),
        ));
    }

    let mut seen_prevouts = HashSet::with_capacity(tx.inputs.len());
    let mut spent_outputs: Vec<TxOut> = Vec::with_capacity(tx.inputs.len());
    let mut input_sum = Amount::ZERO;
    let mut input_assets: BTreeMap<AssetId, u128> = BTreeMap::new();

    for inp in &tx.inputs {
        if !seen_prevouts.insert(inp.prevout) {
            return Err(ConsensusError::InvalidTransaction(format!(
                "duplicate input prevout {:?}",
                inp.prevout
            )));
        }
        let entry = utxos
            .get_utxo(&inp.prevout)?
            .ok_or(ConsensusError::MissingUtxo(inp.prevout))?;

        if entry.is_coinbase && height < entry.height.saturating_add(coinbase_maturity) {
            return Err(ConsensusError::ImmatureCoinbase);
        }

        input_sum = input_sum
            .checked_add(entry.output.value)
            .map_err(|_| ConsensusError::ArithmeticOverflow)?;

        for asset in &entry.output.assets {
            let total = input_assets.entry(asset.asset_id).or_insert(0);
            *total = total
                .checked_add(u128::from(asset.amount))
                .ok_or(ConsensusError::ArithmeticOverflow)?;
        }

        spent_outputs.push(entry.output);
    }

    let mut output_sum = Amount::ZERO;
    let mut output_assets: BTreeMap<AssetId, u128> = BTreeMap::new();

    for out in &tx.outputs {
        output_sum = output_sum
            .checked_add(out.value)
            .map_err(|_| ConsensusError::ArithmeticOverflow)?;
        for asset in &out.assets {
            if asset.amount == 0 {
                return Err(ConsensusError::InvalidTransaction(
                    "zero-amount native asset output is forbidden".to_owned(),
                ));
            }
            let total = output_assets.entry(asset.asset_id).or_insert(0);
            *total = total
                .checked_add(u128::from(asset.amount))
                .ok_or(ConsensusError::ArithmeticOverflow)?;
        }
    }

    let fee = input_sum.checked_sub(output_sum).map_err(|_| {
        ConsensusError::InvalidTransaction("output value exceeds input value".to_owned())
    })?;

    if input_assets != output_assets {
        return Err(ConsensusError::InvalidTransaction(
            "native asset conservation violated".to_owned(),
        ));
    }

    let mut cu_used: u64 = 0;
    for idx in 0..tx.inputs.len() {
        let exec = verify_input_spend(tx, idx, &spent_outputs, height, timestamp).map_err(|e| {
            ConsensusError::InvalidTransaction(format!("input {idx} script failed: {e}"))
        })?;
        cu_used = cu_used
            .checked_add(exec.cu_used)
            .ok_or(ConsensusError::ArithmeticOverflow)?;
        if cu_used > MAX_TX_CU {
            return Err(ConsensusError::InvalidTransaction(
                "transaction exceeded MAX_TX_CU".to_owned(),
            ));
        }
    }

    Ok(ValidatedTx { fee, cu_used })
}
