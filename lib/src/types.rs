//! This module re-exports the core data types used in the Bitcoin library.

mod block;
mod blockchain;
mod transaction;

pub use block::{Block, BlockHeader};
pub use blockchain::Blockchain;
pub use transaction::{Transaction, TransactionInput, TransactionOutput};
