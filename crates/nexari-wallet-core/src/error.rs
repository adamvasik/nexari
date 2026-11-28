//! Error definitions for `nexari-wallet-core`.

use nexari_primitives::AddressError;
use nexari_primitives::codec::CodecError;
use nexari_script::ScriptError;
use thiserror::Error;

/// Errors returned by wallet key derivation, keystore encryption, coin selection, or `PSBT` signing.
#[derive(Debug, Error)]
pub enum WalletError {
    /// Invalid `BIP-39` mnemonic or entropy.
    #[error("mnemonic error: {0}")]
    Mnemonic(String),
    /// Invalid `SLIP-10` derivation index or key material.
    #[error("key derivation error: {0}")]
    Derivation(String),
    /// Password-based key derivation (`Argon2id`) error.
    #[error("key derivation parameter error: {0}")]
    Kdf(String),
    /// Symmetric encryption/decryption failure or wrong passphrase.
    #[error("keystore decryption failed (wrong passphrase or corrupted file)")]
    DecryptionFailed,
    /// Underlying filesystem I/O or JSON serialization failure.
    #[error("wallet I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Keystore JSON parsing/serialization error.
    #[error("keystore serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Insufficient mature spendable balance for target amount + fees.
    #[error("insufficient spendable funds: available {available} nexa, required {required} nexa")]
    InsufficientFunds {
        /// Total mature balance across candidate UTXOs.
        available: u64,
        /// Minimum required target amount plus fee.
        required: u64,
    },
    /// Invalid recipient address or network mismatch.
    #[error("address error: {0}")]
    Address(#[from] AddressError),
    /// Binary `PSBT` codec failure.
    #[error("PSBT codec error: {0}")]
    Codec(#[from] CodecError),
    /// Invalid or incomplete `PSBT` structure.
    #[error("PSBT error: {0}")]
    Psbt(String),
    /// Script signing or verification failure during `PSBT` finalization.
    #[error("script error: {0}")]
    Script(#[from] ScriptError),
}
