#![forbid(unsafe_code)]
//! Unified `CPFP`/`RBF` transaction mempool with orphan resolution and atomic persistence.

pub mod config;
pub mod pool;

pub use config::{MempoolConfig, MempoolError};
pub use pool::{AddTxOutcome, MempoolEntry, TxMempool};
