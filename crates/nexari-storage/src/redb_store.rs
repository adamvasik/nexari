//! Pure-Rust ACID [`ChainStore`] implementation backed by `redb`.

use crate::store::{ChainStore, StorageError};
use crate::types::{BlockIndexEntry, BlockUndo, ConnectStep, UtxoEntry};
use nexari_primitives::codec::{Decode, Encode};
use nexari_primitives::{Block, Hash256, OutPoint};
use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use std::fmt;
use std::path::Path;

const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const HEADERS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("headers");
const BLOCKS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("blocks");
const HEIGHT_TO_HASH: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("height_to_hash");
const UTXOS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("utxos");
const SCRIPT_UTXOS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("script_utxos");
const UNDOS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("undos");
const PLOT_SLOTS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("plot_slots");

const META_TIP_KEY: &str = "tip";
const META_UTXO_COUNT_KEY: &str = "utxo_count";

/// Persistent ACID blockchain store backed by [`redb::Database`].
pub struct RedbStore {
    db: Database,
}

impl fmt::Debug for RedbStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbStore").finish_non_exhaustive()
    }
}

impl RedbStore {
    /// Opens or creates an on-disk `redb` database at `path` and initializes schema tables.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let db = Database::create(path).map_err(map_redb_err)?;
        Self::init_tables(&db)?;
        Ok(Self { db })
    }

    /// Creates an isolated in-memory `redb` database for testing and simulation.
    pub fn in_memory() -> Result<Self, StorageError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(map_redb_err)?;
        Self::init_tables(&db)?;
        Ok(Self { db })
    }

    fn init_tables(db: &Database) -> Result<(), StorageError> {
        let write_txn = db.begin_write().map_err(map_redb_err)?;
        {
            let _ = write_txn.open_table(META).map_err(map_redb_err)?;
            let _ = write_txn.open_table(HEADERS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(BLOCKS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
            let _ = write_txn.open_table(UTXOS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(SCRIPT_UTXOS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(UNDOS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(PLOT_SLOTS).map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }
}

fn map_redb_err<E: fmt::Display>(err: E) -> StorageError {
    StorageError::Backend(err.to_string())
}

fn encode_tip(height: u64, hash: &Hash256) -> Vec<u8> {
    let mut buf = Vec::with_capacity(40);
    height
        .encode(&mut buf)
        .expect("u64 encode to Vec should not fail");
    hash.encode(&mut buf)
        .expect("Hash256 encode to Vec should not fail");
    buf
}

fn decode_tip(bytes: &[u8]) -> Result<(u64, Hash256), StorageError> {
    if bytes.len() != 40 {
        return Err(StorageError::Codec(format!(
            "invalid tip byte length {}",
            bytes.len()
        )));
    }
    let mut h_bytes = [0u8; 8];
    h_bytes.copy_from_slice(&bytes[..8]);
    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(&bytes[8..40]);
    Ok((u64::from_le_bytes(h_bytes), Hash256::from_bytes(hash_bytes)))
}

fn script_utxo_key(script_commitment: &Hash256, outpoint_bytes: &[u8]) -> [u8; 68] {
    let mut key = [0u8; 68];
    key[..32].copy_from_slice(script_commitment.as_bytes());
    key[32..68].copy_from_slice(outpoint_bytes);
    key
}

fn plot_slot_key(height: u64, plot_id: &Hash256) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..8].copy_from_slice(&height.to_be_bytes());
    key[8..40].copy_from_slice(plot_id.as_bytes());
    key
}

fn read_utxo_count_in_txn(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<u64, StorageError> {
    match meta.get(META_UTXO_COUNT_KEY).map_err(map_redb_err)? {
        Some(guard) => Ok(u64::decode_exact(guard.value())?),
        None => Ok(0),
    }
}

fn read_tip_in_txn(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Option<(u64, Hash256)>, StorageError> {
    match meta.get(META_TIP_KEY).map_err(map_redb_err)? {
        Some(guard) => Ok(Some(decode_tip(guard.value())?)),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_lines)]
fn apply_connect_in_txn(
    write_txn: &WriteTransaction,
    step: &ConnectStep,
) -> Result<(), StorageError> {
    let block_hash = step.block.hash();
    let mut meta = write_txn.open_table(META).map_err(map_redb_err)?;
    let mut headers = write_txn.open_table(HEADERS).map_err(map_redb_err)?;
    let mut blocks = write_txn.open_table(BLOCKS).map_err(map_redb_err)?;
    let mut height_to_hash = write_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
    let mut utxos = write_txn.open_table(UTXOS).map_err(map_redb_err)?;
    let mut script_utxos = write_txn.open_table(SCRIPT_UTXOS).map_err(map_redb_err)?;
    let mut undos = write_txn.open_table(UNDOS).map_err(map_redb_err)?;
    let mut plot_slots = write_txn.open_table(PLOT_SLOTS).map_err(map_redb_err)?;

    match read_tip_in_txn(&meta)? {
        None => {
            if step.index.height != 0 || step.index.header.prev_block_hash != Hash256::ZERO {
                return Err(StorageError::InvariantViolation(
                    "first connected block must be genesis at height 0".to_owned(),
                ));
            }
        }
        Some((tip_height, tip_hash)) => {
            if step.index.height != tip_height + 1 || step.index.header.prev_block_hash != tip_hash
            {
                return Err(StorageError::InvariantViolation(format!(
                    "connect height/parent mismatch: expected parent ({tip_height}, {tip_hash}), got ({}, {})",
                    step.index.height, step.index.header.prev_block_hash
                )));
            }
        }
    }

    let mut utxo_count = read_utxo_count_in_txn(&meta)?;

    for outpoint in &step.utxos_to_remove {
        let op_bytes = outpoint.encode_to_vec();
        let existing_bytes = utxos
            .remove(op_bytes.as_slice())
            .map_err(map_redb_err)?
            .ok_or_else(|| {
                StorageError::InvariantViolation(format!(
                    "missing spent UTXO {outpoint:?} during connect"
                ))
            })?;
        let existing = UtxoEntry::decode_exact(existing_bytes.value())?;
        let idx_key = script_utxo_key(&existing.output.script_commitment, &op_bytes);
        script_utxos
            .remove(idx_key.as_slice())
            .map_err(map_redb_err)?;
        utxo_count = utxo_count
            .checked_sub(1)
            .ok_or_else(|| StorageError::InvariantViolation("utxo_count underflow".to_owned()))?;
    }

    for (outpoint, entry) in &step.utxos_to_add {
        let op_bytes = outpoint.encode_to_vec();
        let entry_bytes = entry.encode_to_vec();
        let prev = utxos
            .insert(op_bytes.as_slice(), entry_bytes.as_slice())
            .map_err(map_redb_err)?;
        if prev.is_some() {
            return Err(StorageError::InvariantViolation(format!(
                "duplicate UTXO {outpoint:?} during connect"
            )));
        }
        let idx_key = script_utxo_key(&entry.output.script_commitment, &op_bytes);
        script_utxos
            .insert(idx_key.as_slice(), [].as_slice())
            .map_err(map_redb_err)?;
        utxo_count += 1;
    }

    let mut index = step.index.clone();
    index.is_on_main_chain = true;
    index.has_block_data = true;

    headers
        .insert(
            block_hash.as_bytes().as_slice(),
            index.encode_to_vec().as_slice(),
        )
        .map_err(map_redb_err)?;
    blocks
        .insert(
            block_hash.as_bytes().as_slice(),
            step.block.encode_to_vec().as_slice(),
        )
        .map_err(map_redb_err)?;
    undos
        .insert(
            block_hash.as_bytes().as_slice(),
            step.undo.encode_to_vec().as_slice(),
        )
        .map_err(map_redb_err)?;
    height_to_hash
        .insert(index.height, block_hash.as_bytes().as_slice())
        .map_err(map_redb_err)?;

    let slot_key = plot_slot_key(index.height, &index.header.plot_id);
    if plot_slots
        .get(slot_key.as_slice())
        .map_err(map_redb_err)?
        .is_none()
    {
        plot_slots
            .insert(slot_key.as_slice(), block_hash.as_bytes().as_slice())
            .map_err(map_redb_err)?;
    }

    meta.insert(
        META_TIP_KEY,
        encode_tip(index.height, &block_hash).as_slice(),
    )
    .map_err(map_redb_err)?;
    meta.insert(META_UTXO_COUNT_KEY, utxo_count.encode_to_vec().as_slice())
        .map_err(map_redb_err)?;

    Ok(())
}

fn apply_disconnect_in_txn(
    write_txn: &WriteTransaction,
    expected_tip: &Hash256,
) -> Result<BlockUndo, StorageError> {
    let mut meta = write_txn.open_table(META).map_err(map_redb_err)?;
    let mut headers = write_txn.open_table(HEADERS).map_err(map_redb_err)?;
    let mut height_to_hash = write_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
    let mut utxos = write_txn.open_table(UTXOS).map_err(map_redb_err)?;
    let mut script_utxos = write_txn.open_table(SCRIPT_UTXOS).map_err(map_redb_err)?;
    let undos = write_txn.open_table(UNDOS).map_err(map_redb_err)?;

    let (tip_height, tip_hash) = read_tip_in_txn(&meta)?.ok_or_else(|| {
        StorageError::InvariantViolation("cannot disconnect empty chain".to_owned())
    })?;
    if tip_hash != *expected_tip {
        return Err(StorageError::InvariantViolation(format!(
            "disconnect tip mismatch: expected {expected_tip}, actual {tip_hash}"
        )));
    }

    let idx_bytes = headers
        .get(tip_hash.as_bytes().as_slice())
        .map_err(map_redb_err)?
        .ok_or(StorageError::NotFound)?
        .value()
        .to_vec();
    let mut idx = BlockIndexEntry::decode_exact(&idx_bytes)?;

    let undo_bytes = undos
        .get(tip_hash.as_bytes().as_slice())
        .map_err(map_redb_err)?
        .ok_or(StorageError::NotFound)?
        .value()
        .to_vec();
    let undo = BlockUndo::decode_exact(&undo_bytes)?;

    let mut utxo_count = read_utxo_count_in_txn(&meta)?;

    for outpoint in &undo.created_outpoints {
        let op_bytes = outpoint.encode_to_vec();
        if let Some(removed_guard) = utxos.remove(op_bytes.as_slice()).map_err(map_redb_err)? {
            let entry = UtxoEntry::decode_exact(removed_guard.value())?;
            let idx_key = script_utxo_key(&entry.output.script_commitment, &op_bytes);
            script_utxos
                .remove(idx_key.as_slice())
                .map_err(map_redb_err)?;
            utxo_count = utxo_count.checked_sub(1).ok_or_else(|| {
                StorageError::InvariantViolation("utxo_count underflow on disconnect".to_owned())
            })?;
        }
    }

    for undo_entry in &undo.spent_utxos {
        let op_bytes = undo_entry.outpoint.encode_to_vec();
        let entry_bytes = undo_entry.utxo.encode_to_vec();
        utxos
            .insert(op_bytes.as_slice(), entry_bytes.as_slice())
            .map_err(map_redb_err)?;
        let idx_key = script_utxo_key(&undo_entry.utxo.output.script_commitment, &op_bytes);
        script_utxos
            .insert(idx_key.as_slice(), [].as_slice())
            .map_err(map_redb_err)?;
        utxo_count += 1;
    }

    idx.is_on_main_chain = false;
    headers
        .insert(
            tip_hash.as_bytes().as_slice(),
            idx.encode_to_vec().as_slice(),
        )
        .map_err(map_redb_err)?;
    height_to_hash.remove(tip_height).map_err(map_redb_err)?;

    if tip_height == 0 {
        meta.remove(META_TIP_KEY).map_err(map_redb_err)?;
    } else {
        let parent_hash = idx.header.prev_block_hash;
        meta.insert(
            META_TIP_KEY,
            encode_tip(tip_height - 1, &parent_hash).as_slice(),
        )
        .map_err(map_redb_err)?;
    }

    meta.insert(META_UTXO_COUNT_KEY, utxo_count.encode_to_vec().as_slice())
        .map_err(map_redb_err)?;

    Ok(undo)
}

impl ChainStore for RedbStore {
    fn tip(&self) -> Result<Option<(u64, Hash256)>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = read_txn.open_table(META).map_err(map_redb_err)?;
        read_tip_in_txn(&meta)
    }

    fn get_block_index(&self, hash: &Hash256) -> Result<Option<BlockIndexEntry>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let headers = read_txn.open_table(HEADERS).map_err(map_redb_err)?;
        match headers
            .get(hash.as_bytes().as_slice())
            .map_err(map_redb_err)?
        {
            Some(guard) => Ok(Some(BlockIndexEntry::decode_exact(guard.value())?)),
            None => Ok(None),
        }
    }

    fn get_block_hash_by_height(&self, height: u64) -> Result<Option<Hash256>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let table = read_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
        match table.get(height).map_err(map_redb_err)? {
            Some(guard) => Ok(Some(Hash256::decode_exact(guard.value())?)),
            None => Ok(None),
        }
    }

    fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let blocks = read_txn.open_table(BLOCKS).map_err(map_redb_err)?;
        match blocks
            .get(hash.as_bytes().as_slice())
            .map_err(map_redb_err)?
        {
            Some(guard) => Ok(Some(Block::decode_exact(guard.value())?)),
            None => Ok(None),
        }
    }

    fn get_undo(&self, hash: &Hash256) -> Result<Option<BlockUndo>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let undos = read_txn.open_table(UNDOS).map_err(map_redb_err)?;
        match undos
            .get(hash.as_bytes().as_slice())
            .map_err(map_redb_err)?
        {
            Some(guard) => Ok(Some(BlockUndo::decode_exact(guard.value())?)),
            None => Ok(None),
        }
    }

    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let utxos = read_txn.open_table(UTXOS).map_err(map_redb_err)?;
        let op_bytes = outpoint.encode_to_vec();
        match utxos.get(op_bytes.as_slice()).map_err(map_redb_err)? {
            Some(guard) => Ok(Some(UtxoEntry::decode_exact(guard.value())?)),
            None => Ok(None),
        }
    }

    fn utxo_count(&self) -> Result<u64, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = read_txn.open_table(META).map_err(map_redb_err)?;
        read_utxo_count_in_txn(&meta)
    }

    fn get_utxos_by_script(
        &self,
        script_commitment: &Hash256,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let script_utxos = read_txn.open_table(SCRIPT_UTXOS).map_err(map_redb_err)?;
        let utxos = read_txn.open_table(UTXOS).map_err(map_redb_err)?;

        let start = script_utxo_key(script_commitment, &[0u8; 36]);
        let end = script_utxo_key(script_commitment, &[0xFFu8; 36]);

        let mut results = Vec::new();
        for item in script_utxos
            .range(start.as_slice()..=end.as_slice())
            .map_err(map_redb_err)?
        {
            let (k_guard, _) = item.map_err(map_redb_err)?;
            let key_bytes = k_guard.value();
            if key_bytes.len() != 68 {
                continue;
            }
            let op_bytes = &key_bytes[32..68];
            let outpoint = OutPoint::decode_exact(op_bytes)?;
            let utxo_guard = utxos.get(op_bytes).map_err(map_redb_err)?.ok_or_else(|| {
                StorageError::InvariantViolation("dangling script UTXO index entry".to_owned())
            })?;
            let entry = UtxoEntry::decode_exact(utxo_guard.value())?;
            results.push((outpoint, entry));
        }
        Ok(results)
    }

    fn get_header_by_height_and_plot(
        &self,
        height: u64,
        plot_id: &Hash256,
    ) -> Result<Option<Hash256>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let plot_slots = read_txn.open_table(PLOT_SLOTS).map_err(map_redb_err)?;
        let key = plot_slot_key(height, plot_id);
        match plot_slots.get(key.as_slice()).map_err(map_redb_err)? {
            Some(guard) => Ok(Some(Hash256::decode_exact(guard.value())?)),
            None => Ok(None),
        }
    }

    fn put_block_and_index(
        &self,
        block: &Block,
        index: &BlockIndexEntry,
    ) -> Result<(), StorageError> {
        let block_hash = block.hash();
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            let mut headers = write_txn.open_table(HEADERS).map_err(map_redb_err)?;
            let mut blocks = write_txn.open_table(BLOCKS).map_err(map_redb_err)?;
            let mut plot_slots = write_txn.open_table(PLOT_SLOTS).map_err(map_redb_err)?;

            let mut stored_index = index.clone();
            stored_index.has_block_data = true;
            headers
                .insert(
                    block_hash.as_bytes().as_slice(),
                    stored_index.encode_to_vec().as_slice(),
                )
                .map_err(map_redb_err)?;
            blocks
                .insert(
                    block_hash.as_bytes().as_slice(),
                    block.encode_to_vec().as_slice(),
                )
                .map_err(map_redb_err)?;

            let slot_key = plot_slot_key(stored_index.height, &stored_index.header.plot_id);
            if plot_slots
                .get(slot_key.as_slice())
                .map_err(map_redb_err)?
                .is_none()
            {
                plot_slots
                    .insert(slot_key.as_slice(), block_hash.as_bytes().as_slice())
                    .map_err(map_redb_err)?;
            }
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    fn connect_block_atomic(&self, step: &ConnectStep) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        apply_connect_in_txn(&write_txn, step)?;
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    fn disconnect_tip_atomic(&self, expected_tip: &Hash256) -> Result<BlockUndo, StorageError> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        let undo = apply_disconnect_in_txn(&write_txn, expected_tip)?;
        write_txn.commit().map_err(map_redb_err)?;
        Ok(undo)
    }

    fn reorg_atomic(
        &self,
        disconnect_hashes: &[Hash256],
        connect_steps: &[ConnectStep],
    ) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        for hash in disconnect_hashes {
            apply_disconnect_in_txn(&write_txn, hash)?;
        }
        for step in connect_steps {
            apply_connect_in_txn(&write_txn, step)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexari_primitives::{Amount, BlockHeader, Transaction, TxOut, VdfProofPayload};
    use tempfile::tempdir;

    fn sample_block(height: u64, prev: Hash256, script_commit: Hash256) -> Block {
        let cb = Transaction::new_coinbase(
            height,
            vec![TxOut {
                value: Amount::from_nex(25).unwrap(),
                script_commitment: script_commit,
                assets: Vec::new(),
                datum_hash: None,
            }],
        );
        let header = BlockHeader {
            version: 1,
            height,
            timestamp: 1_700_000_000 + height * 20,
            prev_block_hash: prev,
            tx_merkle_root: Hash256::ZERO,
            witness_merkle_root: Hash256::ZERO,
            utxo_commitment: Hash256::ZERO,
            base_target: 1_000,
            generation_signature: Hash256::ZERO,
            plot_id: Hash256::from_bytes([1u8; 32]),
            plot_pubkey: [2u8; 32],
            nonce: height,
            scoop: [0u8; 64],
            commitment_bps: 10_000,
            vdf: VdfProofPayload::default(),
            signature: [0u8; 64],
        };
        Block {
            header,
            transactions: vec![cb],
        }
    }

    #[test]
    fn disk_persistence_script_index_and_connect_disconnect_roundtrip() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("chain.redb");
        let script_a = Hash256::from_bytes([0x11; 32]);
        let script_b = Hash256::from_bytes([0x22; 32]);

        let b0 = sample_block(0, Hash256::ZERO, script_a);
        let b0_hash = b0.hash();
        let cb0_outpoint = OutPoint {
            txid: b0.transactions[0].txid(),
            vout: 0,
        };
        let cb0_utxo = UtxoEntry {
            output: b0.transactions[0].outputs[0].clone(),
            height: 0,
            is_coinbase: true,
        };

        let b1 = sample_block(1, b0_hash, script_b);
        let b1_hash = b1.hash();
        let cb1_outpoint = OutPoint {
            txid: b1.transactions[0].txid(),
            vout: 0,
        };
        let cb1_utxo = UtxoEntry {
            output: b1.transactions[0].outputs[0].clone(),
            height: 1,
            is_coinbase: true,
        };

        {
            let store = RedbStore::open(&db_path).unwrap();
            assert_eq!(store.tip().unwrap(), None);
            assert_eq!(store.utxo_count().unwrap(), 0);

            store
                .connect_block_atomic(&ConnectStep {
                    block: b0.clone(),
                    index: BlockIndexEntry {
                        header: b0.header.clone(),
                        height: 0,
                        cumulative_work: 100,
                        is_on_main_chain: true,
                        has_block_data: true,
                    },
                    undo: BlockUndo {
                        spent_utxos: Vec::new(),
                        created_outpoints: vec![cb0_outpoint],
                    },
                    utxos_to_add: vec![(cb0_outpoint, cb0_utxo.clone())],
                    utxos_to_remove: Vec::new(),
                })
                .unwrap();

            store
                .connect_block_atomic(&ConnectStep {
                    block: b1.clone(),
                    index: BlockIndexEntry {
                        header: b1.header.clone(),
                        height: 1,
                        cumulative_work: 200,
                        is_on_main_chain: true,
                        has_block_data: true,
                    },
                    undo: BlockUndo {
                        spent_utxos: vec![crate::UndoEntry {
                            outpoint: cb0_outpoint,
                            utxo: cb0_utxo.clone(),
                        }],
                        created_outpoints: vec![cb1_outpoint],
                    },
                    utxos_to_add: vec![(cb1_outpoint, cb1_utxo.clone())],
                    utxos_to_remove: vec![cb0_outpoint],
                })
                .unwrap();
        }

        // Re-open from disk and verify persisted state + script UTXO index + disconnect rollback
        let reopened = RedbStore::open(&db_path).unwrap();
        assert_eq!(reopened.tip().unwrap(), Some((1, b1_hash)));
        assert_eq!(reopened.utxo_count().unwrap(), 1);
        assert_eq!(reopened.get_utxos_by_script(&script_a).unwrap().len(), 0);
        let script_b_utxos = reopened.get_utxos_by_script(&script_b).unwrap();
        assert_eq!(script_b_utxos, vec![(cb1_outpoint, cb1_utxo)]);

        reopened.disconnect_tip_atomic(&b1_hash).unwrap();
        assert_eq!(reopened.tip().unwrap(), Some((0, b0_hash)));
        assert_eq!(reopened.utxo_count().unwrap(), 1);
        assert_eq!(
            reopened.get_utxos_by_script(&script_a).unwrap(),
            vec![(cb0_outpoint, cb0_utxo)]
        );
        assert_eq!(reopened.get_utxos_by_script(&script_b).unwrap(), Vec::new());
    }
}
