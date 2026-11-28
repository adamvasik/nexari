//! Equivocation fraud proof verification for `NexPoC` double-signing slashing (NIP-002).

use crate::ConsensusError;
use nexari_crypto::{Ed25519Scheme, PublicKeyBytes, SignatureBytes, SignatureScheme};
use nexari_primitives::BlockHeader;
use nexari_primitives::codec::{CodecError, Decode, Encode};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// Fraud proof demonstrating that a single `PlotId` signed two distinct blocks at the same height.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    /// First conflicting block header.
    pub header_a: BlockHeader,
    /// Second conflicting block header.
    pub header_b: BlockHeader,
}

impl Encode for EquivocationProof {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.header_a.encode(writer)?;
        self.header_b.encode(writer)?;
        Ok(())
    }
}

impl Decode for EquivocationProof {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let header_a = BlockHeader::decode(reader)?;
        let header_b = BlockHeader::decode(reader)?;
        Ok(Self { header_a, header_b })
    }
}

/// Verifies an [`EquivocationProof`] (same height, same `plot_id` & `plot_pubkey`, distinct hashes, both validly signed).
pub fn verify_equivocation_proof(proof: &EquivocationProof) -> Result<(), ConsensusError> {
    if proof.header_a.height != proof.header_b.height {
        return Err(ConsensusError::InvalidEquivocationProof(
            "headers have different heights".to_owned(),
        ));
    }
    if proof.header_a.plot_id != proof.header_b.plot_id {
        return Err(ConsensusError::InvalidEquivocationProof(
            "headers have different plot_ids".to_owned(),
        ));
    }
    if proof.header_a.plot_pubkey != proof.header_b.plot_pubkey {
        return Err(ConsensusError::InvalidEquivocationProof(
            "headers have different plot_pubkeys".to_owned(),
        ));
    }
    if proof.header_a.hash() == proof.header_b.hash() {
        return Err(ConsensusError::InvalidEquivocationProof(
            "headers are identical".to_owned(),
        ));
    }

    let pk = PublicKeyBytes(proof.header_a.plot_pubkey);
    Ed25519Scheme::verify(
        &pk,
        &proof.header_a.signing_hash(),
        &SignatureBytes(proof.header_a.signature),
    )
    .map_err(|_| {
        ConsensusError::InvalidEquivocationProof("header_a signature invalid".to_owned())
    })?;

    Ed25519Scheme::verify(
        &pk,
        &proof.header_b.signing_hash(),
        &SignatureBytes(proof.header_b.signature),
    )
    .map_err(|_| {
        ConsensusError::InvalidEquivocationProof("header_b signature invalid".to_owned())
    })?;

    Ok(())
}
