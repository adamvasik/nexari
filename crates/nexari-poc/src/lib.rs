#![forbid(unsafe_code)]
//! `NexPoC` Proof-of-Capacity `NexPlot v1` plotting, scoop I/O, and difficulty adjustment (NIP-002).

pub mod difficulty;
pub mod plot_file;
pub mod plot_math;

pub use difficulty::{INITIAL_BASE_TARGET, MAX_BASE_TARGET, MIN_BASE_TARGET, next_base_target};
pub use plot_file::{
    PLOT_FORMAT_VERSION, PLOT_HEADER_BYTES, PLOT_MAGIC, PlotFile, PlotHeader, ScanMatch,
    scan_plot_directory, write_plot_file,
};
pub use plot_math::{
    HASHES_PER_NONCE, compute_effective_deadline, compute_quality, derive_generation_signature,
    extract_scoop, generate_nonce, scoop_index, verify_scoop,
};

use nexari_primitives::codec::{CodecError, Decode, Encode};
use nexari_primitives::{Hash256, HashDomain};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

/// Number of scoops per plotted nonce (`NexPlot v1`).
pub const SCOOPS_PER_NONCE: u64 = 4_096;

/// Size of a single scoop in bytes.
pub const SCOOP_SIZE_BYTES: usize = 64;

/// Total size of a single plotted nonce in bytes (`256 KiB`).
pub const NONCE_SIZE_BYTES: usize = 262_144;

/// Canonical mainnet ideal block interval in seconds.
pub const IDEAL_BLOCK_TIME_SECS: u64 = 20;

/// Minimum `PoC+` effective-capacity multiplier in basis points (`0.125x`).
pub const MIN_COMMITMENT_BPS: u64 = 1_250;

/// Maximum `PoC+` effective-capacity multiplier in basis points (`8.0x`).
pub const MAX_COMMITMENT_BPS: u64 = 80_000;

/// Errors returned by `NexPoC` plotting, scanning, and verification operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PocError {
    /// Plot file I/O or format error.
    #[error("plot I/O error: {0}")]
    Io(String),
    /// Plot header magic, version, or file size was invalid.
    #[error("invalid plot file format: {0}")]
    InvalidFormat(String),
    /// Requested nonce lies outside the plot range.
    #[error("nonce {0} out of plot bounds")]
    NonceOutOfBounds(u64),
    /// Requested scoop index was `>= SCOOPS_PER_NONCE`.
    #[error("scoop index {0} out of bounds")]
    InvalidScoopIndex(u16),
    /// Invalid `base_target` or `commitment_bps` parameter.
    #[error("invalid PoC target or commitment parameter: {0}")]
    InvalidParameter(String),
    /// Scoop proof failed verification against the target.
    #[error("invalid PoC proof")]
    InvalidProof,
}

/// Cryptographic plot identifier derived from a plot public key and pool contract hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlotId(pub Hash256);

impl PlotId {
    /// Derives `PlotId = BLAKE3("nexari.plot.id.v1" || plot_pubkey || pool_contract_hash)`.
    pub fn derive(plot_pubkey: &[u8; 32], pool_contract_hash: &Hash256) -> Self {
        let mut payload = [0u8; 64];
        payload[..32].copy_from_slice(plot_pubkey);
        payload[32..].copy_from_slice(pool_contract_hash.as_bytes());
        Self(Hash256::domain_hash(HashDomain::PlotId, &payload))
    }
}

impl Encode for PlotId {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.0.encode(writer)
    }
}

impl Decode for PlotId {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        Ok(Self(Hash256::decode(reader)?))
    }
}

/// Consensus Proof-of-Capacity header payload for a block solution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocProof {
    /// Identifier of the winning plot.
    pub plot_id: PlotId,
    /// Nonce index within the plot.
    pub nonce: u64,
    /// Winning `64`-byte scoop payload.
    pub scoop: Vec<u8>,
    /// Effective `PoC+` commitment multiplier in basis points.
    pub commitment_bps: u64,
}

/// Plot scoop reader boundary.
pub trait PlotReader {
    /// Returns the `PlotId` bound to this plot file.
    fn plot_id(&self) -> PlotId;

    /// Reads the `64`-byte scoop for `(nonce, scoop_index)`.
    fn read_scoop(&self, nonce: u64, scoop_index: u16) -> Result<[u8; SCOOP_SIZE_BYTES], PocError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plot_id_changes_with_pool_contract() {
        let pk = [7u8; 32];
        let solo = PlotId::derive(&pk, &Hash256::ZERO);
        let pool = PlotId::derive(&pk, &Hash256::from_bytes([1u8; 32]));
        assert_ne!(solo, pool);
    }
}
