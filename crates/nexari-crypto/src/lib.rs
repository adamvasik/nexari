#![forbid(unsafe_code)]
//! Cryptographic primitives, accumulators, and verification traits for Nexari v2.

pub mod ed25519;
pub mod hash_compat;
pub mod merkle;
pub mod mmr;
pub mod taproot;
pub mod vdf;

pub use ed25519::{
    Ed25519Scheme, PublicKeyBytes, SecretKey, SignatureBytes, SignatureScheme, verify_batch,
};
pub use hash_compat::{hash160, sha256};
pub use merkle::{
    MerkleProof, generate_proof as generate_merkle_proof, merkle_root,
    verify_proof as verify_merkle_proof,
};
pub use mmr::{Mmr, MmrProof, verify_mmr_proof};
pub use taproot::{
    TAPLEAF_VERSION_V1, TapLeaf, TapProof, TapTree, compute_output_commitment, tap_branch_hash,
};
pub use vdf::{
    ClassGroupVdf, DEFAULT_VDF_DISCRIMINANT_BITS, TEST_VDF_DISCRIMINANT_BITS, VdfProofOutput,
    VdfVerifier,
};

use thiserror::Error;

/// Errors returned by signature verification, key parsing, and VDF verification routines.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Public key bytes failed curve/group validation.
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    /// Signature bytes failed syntax or cryptographic verification.
    #[error("invalid signature")]
    InvalidSignature,
    /// Batch signature verification failed.
    #[error("batch signature verification failed")]
    BatchVerificationFailed,
    /// VDF proof failed verification.
    #[error("invalid VDF proof")]
    InvalidVdfProof,
}
