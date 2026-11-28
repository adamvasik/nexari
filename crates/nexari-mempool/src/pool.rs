//! Unified `TxMempool` implementation with `CPFP` package selection, opt-in `RBF`, orphan promotion, and persistence.

use crate::config::{MempoolConfig, MempoolError};
use nexari_consensus::{ConsensusError, UtxoLookup, validate_transaction};
use nexari_primitives::codec::{Encode, decode_vec, encode_vec};
use nexari_primitives::{Amount, Block, Hash256, OutPoint, Transaction};
use nexari_storage::{ChainStore, UtxoEntry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

const MAX_RBF_EVICT_CLUSTER: usize = 100;
const MAX_PERSISTED_TXS: usize = 100_000;

/// Validated transaction entry stored inside [`TxMempool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolEntry {
    /// Full transaction.
    pub tx: Transaction,
    /// Non-witness transaction ID.
    pub txid: Hash256,
    /// Witness-committing transaction ID.
    pub wtxid: Hash256,
    /// Canonical encoded byte size.
    pub size_bytes: usize,
    /// Paid fee in `nexa`.
    pub fee: Amount,
    /// Consumed `NexScript` Compute Units.
    pub cu_used: u64,
    /// UNIX timestamp when admitted.
    pub received_at_secs: u64,
}

impl MempoolEntry {
    /// Fee rate in `nexa` per `1,000` bytes.
    pub fn fee_rate_per_kb(&self) -> u64 {
        let size = u64::try_from(self.size_bytes.max(1)).unwrap_or(u64::MAX);
        self.fee.as_nexa().saturating_mul(1_000) / size
    }

    fn signals_rbf(&self) -> bool {
        self.tx.inputs.iter().any(|i| i.sequence < u32::MAX - 1)
    }
}

/// Outcome returned when submitting a transaction to [`TxMempool::add_transaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddTxOutcome {
    /// Transaction was admitted directly.
    Accepted(Hash256),
    /// Transaction replaced conflicting mempool transactions via opt-in `RBF`.
    Replaced {
        /// Newly admitted replacement transaction ID.
        txid: Hash256,
        /// Evicted conflicting transaction IDs (including descendants).
        evicted: Vec<Hash256>,
    },
    /// Transaction was missing one or more parent UTXOs and buffered in the orphan pool.
    StoredAsOrphan(Hash256),
}

/// Unified in-memory transaction pool supporting `CPFP`, opt-in `RBF`, orphans, and reorg sync.
#[derive(Debug, Clone)]
pub struct TxMempool {
    config: MempoolConfig,
    entries: HashMap<Hash256, MempoolEntry>,
    spent_by: HashMap<OutPoint, Hash256>,
    created_by: HashMap<OutPoint, UtxoEntry>,
    orphans: HashMap<Hash256, Transaction>,
    orphan_order: VecDeque<Hash256>,
    total_bytes: usize,
}

impl TxMempool {
    /// Creates an empty [`TxMempool`] with `config`.
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            spent_by: HashMap::new(),
            created_by: HashMap::new(),
            orphans: HashMap::new(),
            orphan_order: VecDeque::new(),
            total_bytes: 0,
        }
    }

    /// Returns the number of admitted transactions currently in the mempool.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no transactions are admitted.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over all transactions currently held in the mempool.
    pub fn all_transactions(&self) -> impl Iterator<Item = &Transaction> {
        self.entries.values().map(|entry| &entry.tx)
    }

    /// Returns total serialized byte size of admitted transactions.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the number of buffered orphan transactions.
    pub fn orphan_count(&self) -> usize {
        self.orphans.len()
    }

    /// Returns `true` if `txid` is admitted in the mempool.
    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }

    /// Returns the [`MempoolEntry`] for `txid`, if present.
    pub fn get(&self, txid: &Hash256) -> Option<&MempoolEntry> {
        self.entries.get(txid)
    }

    /// Submits a transaction to the mempool, handling validation, `RBF`, orphans, and eviction.
    pub fn add_transaction(
        &mut self,
        tx: Transaction,
        store: &impl ChainStore,
        next_height: u64,
        now_secs: u64,
    ) -> Result<AddTxOutcome, MempoolError> {
        let outcome = self.add_transaction_single(tx, store, next_height, now_secs)?;
        if !matches!(outcome, AddTxOutcome::StoredAsOrphan(_)) {
            self.promote_orphans(store, next_height, now_secs);
        }
        Ok(outcome)
    }

    fn add_transaction_single(
        &mut self,
        tx: Transaction,
        store: &impl ChainStore,
        next_height: u64,
        now_secs: u64,
    ) -> Result<AddTxOutcome, MempoolError> {
        if tx.is_coinbase() {
            return Err(MempoolError::Invalid(
                "coinbase transactions cannot enter mempool".to_owned(),
            ));
        }
        if tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(MempoolError::Invalid(
                "transaction must have non-empty inputs and outputs".to_owned(),
            ));
        }
        let txid = tx.txid();
        if self.entries.contains_key(&txid) || self.orphans.contains_key(&txid) {
            return Err(MempoolError::AlreadyExists);
        }

        let direct_conflicts: HashSet<Hash256> = tx
            .inputs
            .iter()
            .filter_map(|inp| self.spent_by.get(&inp.prevout).copied())
            .collect();

        if direct_conflicts.is_empty() {
            let missing_any = tx.inputs.iter().any(|inp| {
                !self.created_by.contains_key(&inp.prevout)
                    && matches!(store.get_utxo(&inp.prevout), Ok(None))
            });
            if missing_any {
                self.insert_orphan(txid, tx);
                return Ok(AddTxOutcome::StoredAsOrphan(txid));
            }
        }

        let (evict_cluster, replaced_fee, max_conflict_feerate) =
            self.prepare_rbf_eviction(&direct_conflicts)?;

        let view = MempoolOverlayView {
            store,
            mempool: self,
            excluded: &evict_cluster,
        };
        let validated = validate_transaction(
            &tx,
            next_height,
            now_secs,
            self.config.coinbase_maturity,
            &view,
        )?;

        let size_bytes = tx.encode_to_vec().len();
        let fee_rate = fee_rate_per_kb(validated.fee, size_bytes);
        if fee_rate < self.config.min_fee_rate_nexa_per_kb {
            return Err(MempoolError::FeeTooLow);
        }

        if !evict_cluster.is_empty() {
            let min_required_fee = replaced_fee
                .checked_add(Amount::from_nexa(self.config.rbf_fee_increment_nexa))
                .map_err(|_| MempoolError::Invalid("fee overflow".to_owned()))?;
            if validated.fee < min_required_fee {
                return Err(MempoolError::RbfRejected(format!(
                    "replacement fee {} < required {}",
                    validated.fee.as_nexa(),
                    min_required_fee.as_nexa()
                )));
            }
            if fee_rate <= max_conflict_feerate {
                return Err(MempoolError::RbfRejected(format!(
                    "replacement fee rate {fee_rate} <= max conflict rate {max_conflict_feerate}"
                )));
            }
        }

        self.check_package_limits(&tx, &evict_cluster)?;

        let mut evicted_list: Vec<Hash256> = evict_cluster.into_iter().collect();
        for ev_id in &evicted_list {
            self.remove_single_entry(ev_id);
        }

        let entry = MempoolEntry {
            txid,
            wtxid: tx.wtxid(),
            size_bytes,
            fee: validated.fee,
            cu_used: validated.cu_used,
            received_at_secs: now_secs,
            tx,
        };
        self.insert_entry(entry, next_height);
        self.evict_to_budget();

        if !self.entries.contains_key(&txid) {
            return Err(MempoolError::FeeTooLow);
        }

        if evicted_list.is_empty() {
            Ok(AddTxOutcome::Accepted(txid))
        } else {
            evicted_list.sort();
            Ok(AddTxOutcome::Replaced {
                txid,
                evicted: evicted_list,
            })
        }
    }

    fn prepare_rbf_eviction(
        &self,
        direct_conflicts: &HashSet<Hash256>,
    ) -> Result<(HashSet<Hash256>, Amount, u64), MempoolError> {
        let mut evict_cluster = HashSet::new();
        let mut replaced_fee = Amount::ZERO;
        let mut max_conflict_feerate: u64 = 0;

        for conflict_id in direct_conflicts {
            let entry = self
                .entries
                .get(conflict_id)
                .expect("conflict in spent_by must exist in entries");
            if !entry.signals_rbf() {
                return Err(MempoolError::RbfRejected(format!(
                    "conflicting tx {conflict_id} does not signal RBF"
                )));
            }
            max_conflict_feerate = max_conflict_feerate.max(entry.fee_rate_per_kb());
            evict_cluster.insert(*conflict_id);
            for desc in self.collect_descendants(conflict_id) {
                evict_cluster.insert(desc);
            }
        }
        if evict_cluster.len() > MAX_RBF_EVICT_CLUSTER {
            return Err(MempoolError::RbfRejected(
                "RBF eviction cluster exceeds limit".to_owned(),
            ));
        }
        for evicted_id in &evict_cluster {
            replaced_fee = replaced_fee
                .checked_add(self.entries[evicted_id].fee)
                .map_err(|_| MempoolError::Invalid("fee overflow".to_owned()))?;
        }
        Ok((evict_cluster, replaced_fee, max_conflict_feerate))
    }

    fn check_package_limits(
        &self,
        tx: &Transaction,
        evict_cluster: &HashSet<Hash256>,
    ) -> Result<(), MempoolError> {
        let mut ancestors = HashSet::new();
        for inp in &tx.inputs {
            let parent_id = inp.prevout.txid;
            if self.entries.contains_key(&parent_id) && !evict_cluster.contains(&parent_id) {
                ancestors.insert(parent_id);
                for anc in self.collect_ancestors(&parent_id) {
                    if !evict_cluster.contains(&anc) {
                        ancestors.insert(anc);
                    }
                }
            }
        }
        if ancestors.len() + 1 > self.config.max_ancestors {
            return Err(MempoolError::PackageLimitExceeded);
        }
        for anc_id in &ancestors {
            let anc_desc_count = self
                .collect_descendants(anc_id)
                .into_iter()
                .filter(|d| !evict_cluster.contains(d))
                .count();
            if anc_desc_count + 2 > self.config.max_descendants {
                return Err(MempoolError::PackageLimitExceeded);
            }
        }
        Ok(())
    }

    fn insert_entry(&mut self, entry: MempoolEntry, next_height: u64) {
        let txid = entry.txid;
        for inp in &entry.tx.inputs {
            self.spent_by.insert(inp.prevout, txid);
        }
        for (vout, out) in entry.tx.outputs.iter().enumerate() {
            let vout_u32 = u32::try_from(vout).expect("output count bounded");
            self.created_by.insert(
                OutPoint {
                    txid,
                    vout: vout_u32,
                },
                UtxoEntry {
                    output: out.clone(),
                    height: next_height,
                    is_coinbase: false,
                },
            );
        }
        self.total_bytes += entry.size_bytes;
        self.entries.insert(txid, entry);
    }

    fn remove_single_entry(&mut self, txid: &Hash256) {
        if let Some(entry) = self.entries.remove(txid) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.size_bytes);
            for inp in &entry.tx.inputs {
                self.spent_by.remove(&inp.prevout);
            }
            for vout in 0..entry.tx.outputs.len() {
                let vout_u32 = u32::try_from(vout).expect("output count bounded");
                self.created_by.remove(&OutPoint {
                    txid: *txid,
                    vout: vout_u32,
                });
            }
        }
    }

    fn remove_with_descendants(&mut self, txid: &Hash256) {
        let mut to_remove = self.collect_descendants(txid);
        to_remove.insert(*txid);
        for id in to_remove {
            self.remove_single_entry(&id);
        }
    }

    fn insert_orphan(&mut self, txid: Hash256, tx: Transaction) {
        if self.config.max_orphans == 0 {
            return;
        }
        while self.orphans.len() >= self.config.max_orphans {
            if let Some(oldest) = self.orphan_order.pop_front() {
                self.orphans.remove(&oldest);
            } else {
                break;
            }
        }
        self.orphans.insert(txid, tx);
        self.orphan_order.push_back(txid);
    }

    fn promote_orphans(&mut self, store: &impl ChainStore, next_height: u64, now_secs: u64) {
        loop {
            let ready_ids: Vec<Hash256> = self
                .orphans
                .iter()
                .filter(|(_, tx)| {
                    tx.inputs.iter().all(|inp| {
                        self.created_by.contains_key(&inp.prevout)
                            || matches!(store.get_utxo(&inp.prevout), Ok(Some(_)))
                    })
                })
                .map(|(id, _)| *id)
                .collect();

            if ready_ids.is_empty() {
                break;
            }
            let mut promoted_any = false;
            for id in ready_ids {
                if let Some(tx) = self.orphans.remove(&id) {
                    self.orphan_order.retain(|x| *x != id);
                    if self
                        .add_transaction_single(tx, store, next_height, now_secs)
                        .is_ok()
                    {
                        promoted_any = true;
                    }
                }
            }
            if !promoted_any {
                break;
            }
        }
    }

    fn collect_ancestors(&self, txid: &Hash256) -> HashSet<Hash256> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(*txid);
        while let Some(cur) = queue.pop_front() {
            if let Some(entry) = self.entries.get(&cur) {
                for inp in &entry.tx.inputs {
                    let parent = inp.prevout.txid;
                    if parent != *txid
                        && self.entries.contains_key(&parent)
                        && visited.insert(parent)
                    {
                        queue.push_back(parent);
                    }
                }
            }
        }
        visited
    }

    fn collect_descendants(&self, txid: &Hash256) -> HashSet<Hash256> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(*txid);
        while let Some(cur) = queue.pop_front() {
            if let Some(entry) = self.entries.get(&cur) {
                for vout in 0..entry.tx.outputs.len() {
                    let outpoint = OutPoint {
                        txid: cur,
                        vout: u32::try_from(vout).expect("output count bounded"),
                    };
                    if let Some(&child) = self.spent_by.get(&outpoint)
                        && child != *txid
                        && visited.insert(child)
                    {
                        queue.push_back(child);
                    }
                }
            }
        }
        visited
    }

    fn evict_to_budget(&mut self) {
        while self.entries.len() > self.config.max_transactions
            || self.total_bytes > self.config.max_size_bytes
        {
            let victim = self
                .entries
                .values()
                .min_by_key(|e| (e.fee_rate_per_kb(), e.txid))
                .map(|e| e.txid);
            let Some(victim_id) = victim else {
                break;
            };
            self.remove_with_descendants(&victim_id);
        }
    }

    /// Computes the `CPFP` ancestor package fee rate (`nexa / 1,000 bytes`) for `txid`.
    pub fn ancestor_package_feerate(&self, txid: &Hash256) -> Option<u64> {
        let entry = self.entries.get(txid)?;
        let mut fee_sum = entry.fee.as_nexa();
        let mut size_sum = entry.size_bytes;
        for anc in self.collect_ancestors(txid) {
            if let Some(anc_entry) = self.entries.get(&anc) {
                fee_sum = fee_sum.saturating_add(anc_entry.fee.as_nexa());
                size_sum = size_sum.saturating_add(anc_entry.size_bytes);
            }
        }
        let denom = u64::try_from(size_sum.max(1)).unwrap_or(u64::MAX);
        Some(fee_sum.saturating_mul(1_000) / denom)
    }

    /// Selects transactions for block inclusion in topological order ranked by `CPFP` package fee rate.
    pub fn select_for_block(&self, max_bytes: usize, max_cu: u64) -> Vec<Transaction> {
        let mut selected = HashSet::new();
        let mut result = Vec::new();
        let mut used_bytes = 0usize;
        let mut used_cu = 0u64;

        loop {
            let mut best: Option<(u64, Hash256, Vec<Hash256>, usize, u64)> = None;

            for &candidate_id in self.entries.keys() {
                if selected.contains(&candidate_id) {
                    continue;
                }
                let mut pkg_ids: Vec<Hash256> = self
                    .collect_ancestors(&candidate_id)
                    .into_iter()
                    .filter(|id| !selected.contains(id))
                    .collect();
                pkg_ids.push(candidate_id);

                let pkg_bytes: usize = pkg_ids.iter().map(|id| self.entries[id].size_bytes).sum();
                let pkg_cu: u64 = pkg_ids.iter().map(|id| self.entries[id].cu_used).sum();
                if used_bytes + pkg_bytes > max_bytes || used_cu + pkg_cu > max_cu {
                    continue;
                }
                let pkg_fee: u64 = pkg_ids
                    .iter()
                    .map(|id| self.entries[id].fee.as_nexa())
                    .fold(0u64, u64::saturating_add);
                let denom = u64::try_from(pkg_bytes.max(1)).unwrap_or(u64::MAX);
                let pkg_rate = pkg_fee.saturating_mul(1_000) / denom;

                let is_better = match &best {
                    None => true,
                    Some((best_rate, best_id, _, _, _)) => {
                        (pkg_rate, candidate_id) > (*best_rate, *best_id)
                    }
                };
                if is_better {
                    best = Some((pkg_rate, candidate_id, pkg_ids, pkg_bytes, pkg_cu));
                }
            }

            let Some((_, _, pkg_ids, pkg_bytes, pkg_cu)) = best else {
                break;
            };
            let ordered = self.topological_subset(&pkg_ids);
            for id in ordered {
                if selected.insert(id) {
                    result.push(self.entries[&id].tx.clone());
                }
            }
            used_bytes += pkg_bytes;
            used_cu += pkg_cu;
        }

        result
    }

    fn topological_subset(&self, subset: &[Hash256]) -> Vec<Hash256> {
        let set: HashSet<Hash256> = subset.iter().copied().collect();
        let mut remaining = set.clone();
        let mut ordered = Vec::with_capacity(subset.len());

        while !remaining.is_empty() {
            let mut ready: Vec<Hash256> = remaining
                .iter()
                .copied()
                .filter(|id| {
                    self.entries[id]
                        .tx
                        .inputs
                        .iter()
                        .all(|inp| !remaining.contains(&inp.prevout.txid))
                })
                .collect();
            ready.sort();
            if ready.is_empty() {
                break;
            }
            for id in ready {
                remaining.remove(&id);
                ordered.push(id);
            }
        }
        ordered
    }

    /// Reconciles the mempool after a canonical block is connected.
    pub fn on_block_connected(&mut self, block: &Block) {
        for tx in &block.transactions {
            let txid = tx.txid();
            if self.entries.contains_key(&txid) {
                self.remove_single_entry(&txid);
            }
            if !tx.is_coinbase() {
                for inp in &tx.inputs {
                    if let Some(conflicting) = self.spent_by.get(&inp.prevout).copied() {
                        self.remove_with_descendants(&conflicting);
                    }
                }
            }
        }
    }

    /// Re-admits non-coinbase transactions from a disconnected block back into the mempool.
    pub fn on_block_disconnected(
        &mut self,
        block: &Block,
        store: &impl ChainStore,
        next_height: u64,
        now_secs: u64,
    ) {
        for tx in block.transactions.iter().skip(1) {
            let _ = self.add_transaction(tx.clone(), store, next_height, now_secs);
        }
    }

    /// Persists all admitted mempool transactions atomically in canonical binary format.
    pub fn save_to_file(&self, path: &Path) -> Result<(), MempoolError> {
        let all_ids: Vec<Hash256> = self.entries.keys().copied().collect();
        let ordered = self.topological_subset(&all_ids);
        let txs: Vec<Transaction> = ordered
            .into_iter()
            .map(|id| self.entries[&id].tx.clone())
            .collect();

        let mut buf = Vec::new();
        encode_vec(&txs, MAX_PERSISTED_TXS, &mut buf)
            .map_err(|e| MempoolError::Io(e.to_string()))?;

        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, &buf).map_err(|e| MempoolError::Io(e.to_string()))?;
        if path.exists() {
            fs::remove_file(path).map_err(|e| MempoolError::Io(e.to_string()))?;
        }
        fs::rename(&tmp_path, path).map_err(|e| MempoolError::Io(e.to_string()))?;
        Ok(())
    }

    /// Loads and re-validates persisted transactions from `path` against `store`.
    pub fn load_from_file(
        path: &Path,
        config: MempoolConfig,
        store: &impl ChainStore,
        next_height: u64,
        now_secs: u64,
    ) -> Result<Self, MempoolError> {
        let bytes = fs::read(path).map_err(|e| MempoolError::Io(e.to_string()))?;
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let txs: Vec<Transaction> = decode_vec(MAX_PERSISTED_TXS, &mut cursor)
            .map_err(|e| MempoolError::Io(e.to_string()))?;
        let pos = usize::try_from(cursor.position()).unwrap_or(bytes.len());
        if pos != bytes.len() {
            return Err(MempoolError::Io(
                "trailing bytes in mempool file".to_owned(),
            ));
        }

        let mut pool = Self::new(config);
        for tx in txs {
            let _ = pool.add_transaction(tx, store, next_height, now_secs);
        }
        Ok(pool)
    }
}

fn fee_rate_per_kb(fee: Amount, size_bytes: usize) -> u64 {
    let denom = u64::try_from(size_bytes.max(1)).unwrap_or(u64::MAX);
    fee.as_nexa().saturating_mul(1_000) / denom
}

struct MempoolOverlayView<'a, S: ChainStore> {
    store: &'a S,
    mempool: &'a TxMempool,
    excluded: &'a HashSet<Hash256>,
}

impl<S: ChainStore> UtxoLookup for MempoolOverlayView<'_, S> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, ConsensusError> {
        if let Some(spender) = self.mempool.spent_by.get(outpoint)
            && !self.excluded.contains(spender)
        {
            return Ok(None);
        }
        if let Some(entry) = self.mempool.created_by.get(outpoint) {
            if self.excluded.contains(&outpoint.txid) {
                return Ok(None);
            }
            return Ok(Some(entry.clone()));
        }
        Ok(self.store.get_utxo(outpoint)?)
    }
}
