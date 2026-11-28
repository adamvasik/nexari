#![forbid(unsafe_code)]
//! Consensus rules, emission schedule, validation, fork-choice, reorg, and equivocation proofs.

pub mod chain;
pub mod emission;
pub mod equivocation;
pub mod genesis;
pub mod validation;
pub mod work;

pub use chain::{BlockAcceptStatus, ChainConfig, ChainManager};
pub use emission::{DEFAULT_COINBASE_MATURITY, block_subsidy};
pub use equivocation::{EquivocationProof, verify_equivocation_proof};
pub use genesis::{GENESIS_TIMESTAMP, build_network_genesis};
pub use validation::{
    StoreUtxoView, UtxoLookup, ValidatedTx, validate_block_stateless, validate_transaction,
};
pub use work::{block_work, cumulative_work};

use nexari_primitives::{Hash256, OutPoint};
use nexari_storage::StorageError;
use thiserror::Error;

/// Errors produced during stateless or stateful block/transaction validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConsensusError {
    /// Block failed proof-of-capacity, VDF, or header signature verification.
    #[error("invalid PoC, VDF, or header proof: {0}")]
    InvalidConsensusProof(String),
    /// Block failed structural/stateless checks.
    #[error("invalid block structure: {0}")]
    InvalidBlock(String),
    /// Block parent hash was not found in the local block index.
    #[error("orphan block: missing parent {0}")]
    OrphanBlock(Hash256),
    /// Block subsidy exceeded the protocol emission schedule plus fees.
    #[error("coinbase reward exceeds allowed subsidy + fees")]
    ExcessiveCoinbaseReward,
    /// Transaction failed UTXO, conservation, or `NexScript` evaluation.
    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),
    /// Referenced input UTXO does not exist or was already spent.
    #[error("missing spent UTXO: {0:?}")]
    MissingUtxo(OutPoint),
    /// Attempted to spend a coinbase output before maturity depth.
    #[error("coinbase output is immature")]
    ImmatureCoinbase,
    /// Equivocation fraud proof failed verification.
    #[error("invalid equivocation proof: {0}")]
    InvalidEquivocationProof(String),
    /// Arithmetic overflow in work or value calculations.
    #[error("consensus arithmetic overflow")]
    ArithmeticOverflow,
    /// Underlying persistent storage error.
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<StorageError> for ConsensusError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err.to_string())
    }
}
