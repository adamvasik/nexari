//! Storage error definitions and abstract [`ChainStore`] trait boundary.

use crate::types::{BlockIndexEntry, BlockUndo, ConnectStep, UtxoEntry};
use nexari_primitives::codec::CodecError;
use nexari_primitives::{Block, Hash256, OutPoint};
use thiserror::Error;

/// Errors returned by persistent chain storage backends.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StorageError {
    /// Requested key or block was not present in storage.
    #[error("storage entry not found")]
    NotFound,
    /// Underlying database backend failure.
    #[error("storage backend error: {0}")]
    Backend(String),
    /// Canonical serialization/deserialization failure.
    #[error("storage codec error: {0}")]
    Codec(String),
    /// Internal state invariant violation (e.g. non-tip disconnect or missing parent).
    #[error("storage invariant violation: {0}")]
    InvariantViolation(String),
}

impl From<CodecError> for StorageError {
    fn from(err: CodecError) -> Self {
        Self::Codec(err.to_string())
    }
}

/// Abstract persistent blockchain, UTXO, and undo store boundary.
pub trait ChainStore {
    /// Returns the current canonical tip `(height, block_hash)`, if initialized.
    fn tip(&self) -> Result<Option<(u64, Hash256)>, StorageError>;

    /// Retrieves indexed metadata for `hash`.
    fn get_block_index(&self, hash: &Hash256) -> Result<Option<BlockIndexEntry>, StorageError>;

    /// Resolves the canonical block hash at `height`.
    fn get_block_hash_by_height(&self, height: u64) -> Result<Option<Hash256>, StorageError>;

    /// Retrieves full block bytes for `hash`.
    fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, StorageError>;

    /// Retrieves the [`BlockUndo`] record for `hash`.
    fn get_undo(&self, hash: &Hash256) -> Result<Option<BlockUndo>, StorageError>;

    /// Retrieves the [`UtxoEntry`] for `outpoint` if currently unspent.
    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, StorageError>;

    /// Returns whether `outpoint` exists in the canonical UTXO set.
    fn contains_utxo(&self, outpoint: &OutPoint) -> Result<bool, StorageError> {
        Ok(self.get_utxo(outpoint)?.is_some())
    }

    /// Returns the total number of unspent outputs in the canonical UTXO set.
    fn utxo_count(&self) -> Result<u64, StorageError>;

    /// Lists all unspent outputs locked to `script_commitment`.
    fn get_utxos_by_script(
        &self,
        script_commitment: &Hash256,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, StorageError>;

    /// Returns the first recorded block hash for `(height, plot_id)`, if any.
    fn get_header_by_height_and_plot(
        &self,
        height: u64,
        plot_id: &Hash256,
    ) -> Result<Option<Hash256>, StorageError>;

    /// Persists a side-chain block and its index entry without altering the canonical tip or UTXOs.
    fn put_block_and_index(
        &self,
        block: &Block,
        index: &BlockIndexEntry,
    ) -> Result<(), StorageError>;

    /// Atomically connects a validated block to the canonical tip.
    fn connect_block_atomic(&self, step: &ConnectStep) -> Result<(), StorageError>;

    /// Atomically disconnects `expected_tip` using its stored [`BlockUndo`].
    fn disconnect_tip_atomic(&self, expected_tip: &Hash256) -> Result<BlockUndo, StorageError>;

    /// Atomically disconnects `disconnect_hashes` (tip-downward) and connects `connect_steps`.
    fn reorg_atomic(
        &self,
        disconnect_hashes: &[Hash256],
        connect_steps: &[ConnectStep],
    ) -> Result<(), StorageError>;
}
