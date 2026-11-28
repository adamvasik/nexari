#![forbid(unsafe_code)]
//! Persistent ACID chain storage (`redb`), UTXO indexing, and atomic undo/reorg support.

pub mod redb_store;
pub mod store;
pub mod types;

pub use redb_store::RedbStore;
pub use store::{ChainStore, StorageError};
pub use types::{BlockIndexEntry, BlockUndo, ConnectStep, UndoEntry, UtxoEntry};
