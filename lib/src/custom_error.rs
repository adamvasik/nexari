//! This module defines custom error types for the Bitcoin library.
use thiserror::Error;

/// Enum representing possible errors in the Bitcoin library.
#[derive(Error, Debug)]
pub enum BtcError {
    /// Error indicating an invalid transaction.
    #[error("Invalid transaction")]
    InvalidTransaction,
    /// Error indicating an invalid block.
    #[error("Invalid block")]
    InvalidBlock,
    /// Error indicating an invalid block header.
    #[error("Invalid block header")]
    InvalidBlockHeader,
    /// Error indicating an invalid transaction input.
    #[error("Invalid transaction input")]
    InvalidTransactionInput,
    /// Error indicating an invalid transaction output.
    #[error("Invalid transaction output")]
    InvalidTransactionOutput,
    /// Error indicating an invalid Merkle root.
    #[error("Invalid Merkle root")]
    InvalidMerkleRoot,
    /// Error indicating an invalid hash.
    #[error("Invalid hash")]
    InvalidHash,
    /// Error indicating an invalid signature.
    #[error("Invalid signature")]
    InvalidSignature,
    /// Error indicating an invalid public key.
    #[error("Invalid public key")]
    InvalidPublicKey,
    /// Error indicating an invalid private key.
    #[error("Invalid private key")]
    InvalidPrivateKey,
}

/// A type alias for `Result` with `BtcError` as the error type.
pub type Result<T> = std::result::Result<T, BtcError>;
