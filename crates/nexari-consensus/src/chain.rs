//! Chain state manager, heaviest-work fork choice, atomic reorgs, and equivocation checks.

use crate::ConsensusError;
use crate::emission::{DEFAULT_COINBASE_MATURITY, block_subsidy};
use crate::equivocation::{EquivocationProof, verify_equivocation_proof};
use crate::validation::{UtxoLookup, validate_block_stateless, validate_transaction};
use crate::work::cumulative_work;
use nexari_crypto::{ClassGroupVdf, VdfVerifier};
use nexari_poc::{
    PlotId, compute_effective_deadline, compute_quality, derive_generation_signature,
    next_base_target, scoop_index, verify_scoop,
};
use nexari_primitives::{Amount, Block, BlockHeader, Hash256, NetworkParams, OutPoint};
use nexari_script::MAX_BLOCK_CU;
use nexari_storage::{BlockIndexEntry, BlockUndo, ChainStore, ConnectStep, UndoEntry, UtxoEntry};
use std::collections::{HashMap, HashSet};

/// Configuration for [`ChainManager`].
#[derive(Debug, Clone)]
pub struct ChainConfig {
    /// Active network parameters.
    pub params: NetworkParams,
    /// Minimum confirmations required before spending coinbase outputs.
    pub coinbase_maturity: u64,
    /// Whether to strictly verify Ed25519 `plot_pubkey` header signatures.
    pub verify_header_signatures: bool,
    /// Whether to strictly verify `NexPoC` scoops, `PoC+` deadlines, base targets, and `VDF` proofs.
    pub verify_poc_and_vdf: bool,
}

impl ChainConfig {
    /// Constructs a production [`ChainConfig`] with full signature, `PoC`, and `VDF` verification.
    pub fn new(params: NetworkParams) -> Self {
        Self {
            params,
            coinbase_maturity: DEFAULT_COINBASE_MATURITY,
            verify_header_signatures: true,
            verify_poc_and_vdf: true,
        }
    }

    /// Constructs a synthetic testing [`ChainConfig`] with `PoC`/`VDF` checks disabled.
    pub fn for_testing(params: NetworkParams) -> Self {
        Self {
            params,
            coinbase_maturity: 1,
            verify_header_signatures: true,
            verify_poc_and_vdf: false,
        }
    }
}

/// Outcome of submitting a candidate block to [`ChainManager::process_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockAcceptStatus {
    /// Block extended the current canonical chain tip.
    ConnectedToTip,
    /// Valid block stored on a side branch with lower or equal cumulative work.
    StoredOnSideChain,
    /// Heavier valid fork triggered an atomic chain reorganization.
    Reorganized,
    /// Block hash was already indexed locally.
    AlreadyKnown,
}

/// Stateful consensus engine orchestrating validation, fork choice, and atomic reorgs.
#[derive(Debug)]
pub struct ChainManager<S: ChainStore> {
    store: S,
    config: ChainConfig,
    vdf: ClassGroupVdf,
}

impl<S: ChainStore> ChainManager<S> {
    /// Creates a new [`ChainManager`] backed by `store`.
    pub fn new(store: S, config: ChainConfig) -> Self {
        let vdf = ClassGroupVdf::for_network(config.params.network);
        Self { store, config, vdf }
    }

    /// Returns a reference to the underlying [`ChainStore`].
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns the active [`ChainConfig`].
    pub fn config(&self) -> &ChainConfig {
        &self.config
    }

    /// Checks whether `header` conflicts with a previously seen valid header at `(height, plot_id)`.
    pub fn check_equivocation(
        &self,
        header: &BlockHeader,
    ) -> Result<Option<EquivocationProof>, ConsensusError> {
        let Some(existing_hash) = self
            .store
            .get_header_by_height_and_plot(header.height, &header.plot_id)?
        else {
            return Ok(None);
        };
        if existing_hash == header.hash() {
            return Ok(None);
        }
        let Some(existing_entry) = self.store.get_block_index(&existing_hash)? else {
            return Ok(None);
        };
        let proof = EquivocationProof {
            header_a: existing_entry.header,
            header_b: header.clone(),
        };
        if verify_equivocation_proof(&proof).is_ok() {
            Ok(Some(proof))
        } else {
            Ok(None)
        }
    }

    /// Validates `block` and updates canonical chain state, side branches, or performs an atomic reorg.
    pub fn process_block(&self, block: Block) -> Result<BlockAcceptStatus, ConsensusError> {
        let block_hash = block.hash();
        if self.store.get_block_index(&block_hash)?.is_some() {
            return Ok(BlockAcceptStatus::AlreadyKnown);
        }

        validate_block_stateless(&block, self.config.verify_header_signatures)?;

        let current_tip = self.store.tip()?;
        let (expected_height, cum_work) = if block.header.prev_block_hash == Hash256::ZERO {
            if current_tip.is_some() {
                return Err(ConsensusError::InvalidBlock(
                    "conflicting genesis block after chain initialization".to_owned(),
                ));
            }
            if block.header.height != 0 {
                return Err(ConsensusError::InvalidBlock(
                    "genesis block must have height 0".to_owned(),
                ));
            }
            (0, cumulative_work(0, block.header.base_target)?)
        } else {
            let parent_idx = self
                .store
                .get_block_index(&block.header.prev_block_hash)?
                .ok_or(ConsensusError::OrphanBlock(block.header.prev_block_hash))?;
            let height = parent_idx.height + 1;
            if block.header.height != height {
                return Err(ConsensusError::InvalidBlock(format!(
                    "expected block height {height}, got {}",
                    block.header.height
                )));
            }
            if block.header.timestamp < parent_idx.header.timestamp {
                return Err(ConsensusError::InvalidBlock(
                    "block timestamp precedes parent timestamp".to_owned(),
                ));
            }
            if self.config.verify_poc_and_vdf {
                self.verify_poc_and_vdf_header(&block.header, &parent_idx)?;
            }
            (
                height,
                cumulative_work(parent_idx.cumulative_work, block.header.base_target)?,
            )
        };

        let index_entry = BlockIndexEntry {
            header: block.header.clone(),
            height: expected_height,
            cumulative_work: cum_work,
            is_on_main_chain: false,
            has_block_data: true,
        };

        let extends_tip = match current_tip {
            None => block.header.prev_block_hash == Hash256::ZERO,
            Some((_, tip_hash)) => block.header.prev_block_hash == tip_hash,
        };

        if extends_tip {
            let mut overlay = OverlayUtxoView::new(&self.store);
            let step = self.validate_and_build_step(&block, index_entry, &mut overlay)?;
            self.store.connect_block_atomic(&step)?;
            return Ok(BlockAcceptStatus::ConnectedToTip);
        }

        let (_, tip_hash) = current_tip.expect("non-tip branch requires existing tip");
        let tip_idx = self
            .store
            .get_block_index(&tip_hash)?
            .ok_or_else(|| ConsensusError::Storage("missing tip index entry".to_owned()))?;

        if cum_work <= tip_idx.cumulative_work {
            self.store.put_block_and_index(&block, &index_entry)?;
            return Ok(BlockAcceptStatus::StoredOnSideChain);
        }

        self.execute_reorg(block, index_entry, tip_hash)
    }

    fn execute_reorg(
        &self,
        new_tip_block: Block,
        new_tip_index: BlockIndexEntry,
        old_tip_hash: Hash256,
    ) -> Result<BlockAcceptStatus, ConsensusError> {
        let mut fork_items: Vec<(Block, BlockIndexEntry)> = vec![(new_tip_block, new_tip_index)];
        let mut cursor_hash = fork_items[0].0.header.prev_block_hash;

        let common_ancestor_height = loop {
            let idx = self
                .store
                .get_block_index(&cursor_hash)?
                .ok_or(ConsensusError::OrphanBlock(cursor_hash))?;
            if idx.is_on_main_chain {
                break idx.height;
            }
            let blk = self.store.get_block(&cursor_hash)?.ok_or_else(|| {
                ConsensusError::InvalidBlock(format!("missing side-chain block body {cursor_hash}"))
            })?;
            cursor_hash = idx.header.prev_block_hash;
            fork_items.push((blk, idx));
        };
        fork_items.reverse();

        let mut disconnect_hashes = Vec::new();
        let mut walk_hash = old_tip_hash;
        loop {
            let idx = self.store.get_block_index(&walk_hash)?.ok_or_else(|| {
                ConsensusError::Storage("missing main-chain index during reorg".to_owned())
            })?;
            if idx.height <= common_ancestor_height {
                break;
            }
            disconnect_hashes.push(walk_hash);
            walk_hash = idx.header.prev_block_hash;
        }

        // Simulate disconnect + reconnect on an in-memory overlay before mutating storage.
        let mut overlay = OverlayUtxoView::new(&self.store);
        for hash in &disconnect_hashes {
            let undo = self
                .store
                .get_undo(hash)?
                .ok_or_else(|| ConsensusError::Storage(format!("missing undo for {hash}")))?;
            overlay.apply_undo(&undo);
        }

        let mut connect_steps = Vec::with_capacity(fork_items.len());
        for (blk, idx) in fork_items {
            let step = self.validate_and_build_step(&blk, idx, &mut overlay)?;
            connect_steps.push(step);
        }

        self.store
            .reorg_atomic(&disconnect_hashes, &connect_steps)?;
        Ok(BlockAcceptStatus::Reorganized)
    }

    fn verify_poc_and_vdf_header(
        &self,
        header: &BlockHeader,
        parent_idx: &BlockIndexEntry,
    ) -> Result<(), ConsensusError> {
        let expected_bt = if header.height == 1 {
            parent_idx.header.base_target
        } else {
            let grandparent = self
                .store
                .get_block_index(&parent_idx.header.prev_block_hash)?
                .ok_or(ConsensusError::OrphanBlock(
                    parent_idx.header.prev_block_hash,
                ))?;
            let elapsed = parent_idx
                .header
                .timestamp
                .saturating_sub(grandparent.header.timestamp);
            next_base_target(
                parent_idx.header.base_target,
                elapsed,
                self.config.params.target_block_time_secs,
            )
        };
        if header.base_target != expected_bt {
            return Err(ConsensusError::InvalidConsensusProof(format!(
                "base_target mismatch: expected {expected_bt}, got {}",
                header.base_target
            )));
        }

        let expected_gen_sig =
            derive_generation_signature(&parent_idx.header.vdf.output, header.height);
        if header.generation_signature != expected_gen_sig {
            return Err(ConsensusError::InvalidConsensusProof(
                "generation_signature mismatch".to_owned(),
            ));
        }

        if header.vdf.iterations != self.config.params.vdf_iterations_per_block {
            return Err(ConsensusError::InvalidConsensusProof(format!(
                "vdf iterations mismatch: expected {}, got {}",
                self.config.params.vdf_iterations_per_block, header.vdf.iterations
            )));
        }

        self.vdf
            .verify_proof(
                &header.generation_signature,
                &header.vdf.output,
                &header.vdf.proof,
                header.vdf.iterations,
            )
            .map_err(|e| ConsensusError::InvalidConsensusProof(e.to_string()))?;

        let s_idx = scoop_index(&header.generation_signature);
        if !verify_scoop(PlotId(header.plot_id), header.nonce, s_idx, &header.scoop) {
            return Err(ConsensusError::InvalidConsensusProof(
                "scoop verification failed".to_owned(),
            ));
        }

        let quality = compute_quality(&header.generation_signature, &header.scoop);
        let deadline =
            compute_effective_deadline(quality, header.base_target, header.commitment_bps)
                .map_err(|e| ConsensusError::InvalidConsensusProof(e.to_string()))?;
        let min_timestamp = parent_idx.header.timestamp.saturating_add(deadline);
        if header.timestamp < min_timestamp {
            return Err(ConsensusError::InvalidConsensusProof(format!(
                "block timestamp {} precedes deadline timestamp {min_timestamp}",
                header.timestamp
            )));
        }

        Ok(())
    }

    fn validate_and_build_step(
        &self,
        block: &Block,
        index: BlockIndexEntry,
        overlay: &mut OverlayUtxoView<'_, S>,
    ) -> Result<ConnectStep, ConsensusError> {
        let height = block.header.height;
        let timestamp = block.header.timestamp;

        let mut in_block_view = BlockValidationOverlay {
            base: overlay,
            created: HashMap::new(),
            spent_from_base: HashMap::new(),
            spent_from_created: HashSet::new(),
        };

        let total_fees = self.validate_non_coinbase_txs(
            &block.transactions[1..],
            height,
            timestamp,
            &mut in_block_view,
        )?;

        let coinbase_tx = &block.transactions[0];
        let mut coinbase_out_sum = Amount::ZERO;
        for out in &coinbase_tx.outputs {
            if !out.assets.is_empty() {
                return Err(ConsensusError::InvalidBlock(
                    "coinbase outputs cannot carry native assets".to_owned(),
                ));
            }
            coinbase_out_sum = coinbase_out_sum
                .checked_add(out.value)
                .map_err(|_| ConsensusError::ArithmeticOverflow)?;
        }

        let max_coinbase = block_subsidy(height, &self.config.params)
            .checked_add(total_fees)
            .map_err(|_| ConsensusError::ArithmeticOverflow)?;
        if coinbase_out_sum > max_coinbase {
            return Err(ConsensusError::ExcessiveCoinbaseReward);
        }

        let mut created_outpoints = Vec::new();
        let cb_txid = coinbase_tx.txid();
        for (vout, out) in coinbase_tx.outputs.iter().enumerate() {
            let vout_u32 = u32::try_from(vout).map_err(|_| ConsensusError::ArithmeticOverflow)?;
            let outpoint = OutPoint {
                txid: cb_txid,
                vout: vout_u32,
            };
            created_outpoints.push(outpoint);
            in_block_view.created.insert(
                outpoint,
                UtxoEntry {
                    output: out.clone(),
                    height,
                    is_coinbase: true,
                },
            );
        }

        for tx in block.transactions.iter().skip(1) {
            let txid = tx.txid();
            for vout in 0..tx.outputs.len() {
                let vout_u32 =
                    u32::try_from(vout).map_err(|_| ConsensusError::ArithmeticOverflow)?;
                created_outpoints.push(OutPoint {
                    txid,
                    vout: vout_u32,
                });
            }
        }

        let spent_utxos: Vec<UndoEntry> = in_block_view
            .spent_from_base
            .iter()
            .map(|(outpoint, utxo)| UndoEntry {
                outpoint: *outpoint,
                utxo: utxo.clone(),
            })
            .collect();
        let utxos_to_remove: Vec<OutPoint> =
            in_block_view.spent_from_base.keys().copied().collect();
        let utxos_to_add: Vec<(OutPoint, UtxoEntry)> = in_block_view.created.into_iter().collect();

        // Advance the overlay for subsequent blocks in a multi-block reorg validation.
        for op in &utxos_to_remove {
            overlay.remove_utxo(*op);
        }
        for (op, entry) in &utxos_to_add {
            overlay.insert_utxo(*op, entry.clone());
        }

        Ok(ConnectStep {
            block: block.clone(),
            index,
            undo: BlockUndo {
                spent_utxos,
                created_outpoints,
            },
            utxos_to_add,
            utxos_to_remove,
        })
    }

    fn validate_non_coinbase_txs(
        &self,
        txs: &[nexari_primitives::Transaction],
        height: u64,
        timestamp: u64,
        in_block_view: &mut BlockValidationOverlay<'_, S>,
    ) -> Result<Amount, ConsensusError> {
        let mut total_fees = Amount::ZERO;
        let mut total_cu: u64 = 0;

        for tx in txs {
            let validated = validate_transaction(
                tx,
                height,
                timestamp,
                self.config.coinbase_maturity,
                in_block_view,
            )?;
            total_fees = total_fees
                .checked_add(validated.fee)
                .map_err(|_| ConsensusError::ArithmeticOverflow)?;
            total_cu = total_cu
                .checked_add(validated.cu_used)
                .ok_or(ConsensusError::ArithmeticOverflow)?;
            if total_cu > MAX_BLOCK_CU {
                return Err(ConsensusError::InvalidBlock(
                    "block exceeded MAX_BLOCK_CU".to_owned(),
                ));
            }

            for inp in &tx.inputs {
                if in_block_view.created.remove(&inp.prevout).is_some() {
                    in_block_view.spent_from_created.insert(inp.prevout);
                } else {
                    let prev_entry = in_block_view
                        .base
                        .get_utxo(&inp.prevout)?
                        .ok_or(ConsensusError::MissingUtxo(inp.prevout))?;
                    in_block_view
                        .spent_from_base
                        .insert(inp.prevout, prev_entry);
                }
            }

            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                let vout_u32 =
                    u32::try_from(vout).map_err(|_| ConsensusError::ArithmeticOverflow)?;
                let outpoint = OutPoint {
                    txid,
                    vout: vout_u32,
                };
                in_block_view.created.insert(
                    outpoint,
                    UtxoEntry {
                        output: out.clone(),
                        height,
                        is_coinbase: false,
                    },
                );
            }
        }

        Ok(total_fees)
    }
}

struct OverlayUtxoView<'a, S: ChainStore> {
    store: &'a S,
    overrides: HashMap<OutPoint, Option<UtxoEntry>>,
}

impl<'a, S: ChainStore> OverlayUtxoView<'a, S> {
    fn new(store: &'a S) -> Self {
        Self {
            store,
            overrides: HashMap::new(),
        }
    }

    fn insert_utxo(&mut self, outpoint: OutPoint, entry: UtxoEntry) {
        self.overrides.insert(outpoint, Some(entry));
    }

    fn remove_utxo(&mut self, outpoint: OutPoint) {
        self.overrides.insert(outpoint, None);
    }

    fn apply_undo(&mut self, undo: &BlockUndo) {
        for outpoint in &undo.created_outpoints {
            self.remove_utxo(*outpoint);
        }
        for spent in &undo.spent_utxos {
            self.insert_utxo(spent.outpoint, spent.utxo.clone());
        }
    }
}

impl<S: ChainStore> UtxoLookup for OverlayUtxoView<'_, S> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, ConsensusError> {
        if let Some(entry_opt) = self.overrides.get(outpoint) {
            return Ok(entry_opt.clone());
        }
        Ok(self.store.get_utxo(outpoint)?)
    }
}

struct BlockValidationOverlay<'a, S: ChainStore> {
    base: &'a OverlayUtxoView<'a, S>,
    created: HashMap<OutPoint, UtxoEntry>,
    spent_from_base: HashMap<OutPoint, UtxoEntry>,
    spent_from_created: HashSet<OutPoint>,
}

impl<S: ChainStore> UtxoLookup for BlockValidationOverlay<'_, S> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, ConsensusError> {
        if self.spent_from_created.contains(outpoint) || self.spent_from_base.contains_key(outpoint)
        {
            return Ok(None);
        }
        if let Some(entry) = self.created.get(outpoint) {
            return Ok(Some(entry.clone()));
        }
        self.base.get_utxo(outpoint)
    }
}
