//! Mempool policy configuration and error definitions.

use nexari_consensus::{ConsensusError, DEFAULT_COINBASE_MATURITY};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Configuration parameters for [`crate::TxMempool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolConfig {
    /// Maximum aggregate serialized transaction bytes in the mempool (`64 MiB` default).
    pub max_size_bytes: usize,
    /// Maximum number of pending transactions (`50_000` default).
    pub max_transactions: usize,
    /// Minimum fee rate in `nexa` per kilobyte (`1_000` default).
    pub min_fee_rate_nexa_per_kb: u64,
    /// Maximum ancestor chain depth including the transaction itself (`25` default).
    pub max_ancestors: usize,
    /// Maximum descendant count including the transaction itself (`25` default).
    pub max_descendants: usize,
    /// Maximum unlinked orphan transactions buffered (`100` default).
    pub max_orphans: usize,
    /// Minimum additional fee in `nexa` required for an `RBF` replacement (`1_000` default).
    pub rbf_fee_increment_nexa: u64,
    /// Coinbase confirmation maturity enforced during mempool admission.
    pub coinbase_maturity: u64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_size_bytes: 64 * 1024 * 1024,
            max_transactions: 50_000,
            min_fee_rate_nexa_per_kb: 1_000,
            max_ancestors: 25,
            max_descendants: 25,
            max_orphans: 100,
            rbf_fee_increment_nexa: 1_000,
            coinbase_maturity: DEFAULT_COINBASE_MATURITY,
        }
    }
}

/// Errors returned by mempool insertion, `RBF` replacement, eviction, or persistence.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MempoolError {
    /// Transaction already exists in the mempool or orphan pool.
    #[error("transaction already in mempool")]
    AlreadyExists,
    /// Transaction fee rate is below the current eviction/minimum floor.
    #[error("transaction fee rate below mempool minimum")]
    FeeTooLow,
    /// Conflicting transaction did not signal `RBF` or replacement fee/feerate was insufficient.
    #[error("RBF replacement rejected: {0}")]
    RbfRejected(String),
    /// Ancestor or descendant package limits exceeded.
    #[error("ancestor/descendant package limit exceeded")]
    PackageLimitExceeded,
    /// Transaction failed validation.
    #[error("invalid mempool transaction: {0}")]
    Invalid(String),
    /// Underlying persistence or storage I/O failure.
    #[error("mempool I/O error: {0}")]
    Io(String),
}

impl From<ConsensusError> for MempoolError {
    fn from(err: ConsensusError) -> Self {
        Self::Invalid(err.to_string())
    }
}
