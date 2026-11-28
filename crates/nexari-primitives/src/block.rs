//! Consensus block header and block payload definitions (NIP-002).

use crate::codec::{CodecError, Decode, Encode, decode_vec, encode_vec};
use crate::hash::{Hash256, HashDomain};
use crate::transaction::Transaction;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io::{Read, Write};

/// Maximum transactions permitted in a single block.
pub const MAX_BLOCK_TXS: usize = 50_000;

/// Maximum byte length for VDF output or proof payloads.
pub const MAX_VDF_BYTES: usize = 4_096;

mod serde_bytes64 {
    use super::{Deserializer, Serializer};
    use serde::{Deserialize, Serialize};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            bytes.as_slice().serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let vec = if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            hex::decode(s.trim()).map_err(serde::de::Error::custom)?
        } else {
            Vec::<u8>::deserialize(deserializer)?
        };
        vec.try_into()
            .map_err(|_| serde::de::Error::custom("expected exactly 64 bytes"))
    }
}

/// Wesolowski VDF output and proof payload carried by a [`BlockHeader`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VdfProofPayload {
    /// VDF group element output bytes.
    pub output: Vec<u8>,
    /// Compact $O(\log T)$ Wesolowski proof bytes.
    pub proof: Vec<u8>,
    /// Sequential VDF squaring iterations proven.
    pub iterations: u64,
}

impl Encode for VdfProofPayload {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        if self.output.len() > MAX_VDF_BYTES {
            return Err(CodecError::LengthExceedsLimit {
                len: self.output.len() as u64,
                max: MAX_VDF_BYTES,
            });
        }
        if self.proof.len() > MAX_VDF_BYTES {
            return Err(CodecError::LengthExceedsLimit {
                len: self.proof.len() as u64,
                max: MAX_VDF_BYTES,
            });
        }
        self.output.encode(writer)?;
        self.proof.encode(writer)?;
        self.iterations.encode(writer)?;
        Ok(())
    }
}

impl Decode for VdfProofPayload {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let output = Vec::<u8>::decode(reader)?;
        if output.len() > MAX_VDF_BYTES {
            return Err(CodecError::LengthExceedsLimit {
                len: output.len() as u64,
                max: MAX_VDF_BYTES,
            });
        }
        let proof = Vec::<u8>::decode(reader)?;
        if proof.len() > MAX_VDF_BYTES {
            return Err(CodecError::LengthExceedsLimit {
                len: proof.len() as u64,
                max: MAX_VDF_BYTES,
            });
        }
        let iterations = u64::decode(reader)?;
        Ok(Self {
            output,
            proof,
            iterations,
        })
    }
}

/// Consensus block header committing to transactions, UTXO state, `NexPoC` proof, and VDF.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Block header version (`1`).
    pub version: u32,
    /// Block height (`0` for genesis).
    pub height: u64,
    /// UNIX epoch timestamp in seconds.
    pub timestamp: u64,
    /// Hash of the parent block header.
    pub prev_block_hash: Hash256,
    /// Merkle root of transaction `TxId`s.
    pub tx_merkle_root: Hash256,
    /// Merkle root of transaction `WTxId`s.
    pub witness_merkle_root: Hash256,
    /// State accumulator commitment (e.g. MMR/Utreexo root).
    pub utxo_commitment: Hash256,
    /// Current `NexPoC` difficulty base target.
    pub base_target: u64,
    /// Challenge signature derived from the previous block's VDF output.
    pub generation_signature: Hash256,
    /// Winning `PlotId`.
    pub plot_id: Hash256,
    /// Winning plot's Ed25519 public key.
    pub plot_pubkey: [u8; 32],
    /// Winning nonce inside the plot.
    pub nonce: u64,
    /// Winning 64-byte scoop payload.
    #[serde(with = "serde_bytes64")]
    pub scoop: [u8; 64],
    /// `PoC+` effective capacity multiplier in basis points.
    pub commitment_bps: u64,
    /// Attached Wesolowski VDF proof.
    pub vdf: VdfProofPayload,
    /// Ed25519 signature by `plot_pubkey` over [`BlockHeader::signing_hash`].
    #[serde(with = "serde_bytes64")]
    pub signature: [u8; 64],
}

impl BlockHeader {
    /// Encodes all header fields excluding `signature`.
    pub fn encode_unsigned<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.version.encode(writer)?;
        self.height.encode(writer)?;
        self.timestamp.encode(writer)?;
        self.prev_block_hash.encode(writer)?;
        self.tx_merkle_root.encode(writer)?;
        self.witness_merkle_root.encode(writer)?;
        self.utxo_commitment.encode(writer)?;
        self.base_target.encode(writer)?;
        self.generation_signature.encode(writer)?;
        self.plot_id.encode(writer)?;
        self.plot_pubkey.encode(writer)?;
        self.nonce.encode(writer)?;
        self.scoop.encode(writer)?;
        self.commitment_bps.encode(writer)?;
        self.vdf.encode(writer)?;
        Ok(())
    }

    /// Computes the signing digest for the farmer's block header signature.
    pub fn signing_hash(&self) -> Hash256 {
        let mut buf = b"header_sig".to_vec();
        self.encode_unsigned(&mut buf)
            .expect("encoding unsigned header to Vec<u8> should not fail");
        Hash256::domain_hash(HashDomain::SigHash, &buf)
    }

    /// Computes the canonical block header hash (`HashDomain::BlockHeader`).
    pub fn hash(&self) -> Hash256 {
        Hash256::domain_hash_encodable(HashDomain::BlockHeader, self)
    }
}

impl Encode for BlockHeader {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.encode_unsigned(writer)?;
        self.signature.encode(writer)?;
        Ok(())
    }
}

impl Decode for BlockHeader {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let version = u32::decode(reader)?;
        let height = u64::decode(reader)?;
        let timestamp = u64::decode(reader)?;
        let prev_block_hash = Hash256::decode(reader)?;
        let tx_merkle_root = Hash256::decode(reader)?;
        let witness_merkle_root = Hash256::decode(reader)?;
        let utxo_commitment = Hash256::decode(reader)?;
        let base_target = u64::decode(reader)?;
        let generation_signature = Hash256::decode(reader)?;
        let plot_id = Hash256::decode(reader)?;
        let plot_pubkey = <[u8; 32]>::decode(reader)?;
        let nonce = u64::decode(reader)?;
        let scoop = <[u8; 64]>::decode(reader)?;
        let commitment_bps = u64::decode(reader)?;
        let vdf = VdfProofPayload::decode(reader)?;
        let signature = <[u8; 64]>::decode(reader)?;
        Ok(Self {
            version,
            height,
            timestamp,
            prev_block_hash,
            tx_merkle_root,
            witness_merkle_root,
            utxo_commitment,
            base_target,
            generation_signature,
            plot_id,
            plot_pubkey,
            nonce,
            scoop,
            commitment_bps,
            vdf,
            signature,
        })
    }
}

/// Complete consensus block containing header and ordered transactions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Block {
    /// Block header.
    pub header: BlockHeader,
    /// Ordered transactions (coinbase MUST be at index `0`).
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Returns the canonical hash of this block (equal to `self.header.hash()`).
    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }
}

impl Encode for Block {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.header.encode(writer)?;
        encode_vec(&self.transactions, MAX_BLOCK_TXS, writer)?;
        Ok(())
    }
}

impl Decode for Block {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let header = BlockHeader::decode(reader)?;
        let transactions = decode_vec(MAX_BLOCK_TXS, reader)?;
        Ok(Self {
            header,
            transactions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn sample_header(height: u64) -> BlockHeader {
        BlockHeader {
            version: 1,
            height,
            timestamp: 1_700_000_000,
            prev_block_hash: Hash256::ZERO,
            tx_merkle_root: Hash256::from_bytes([1u8; 32]),
            witness_merkle_root: Hash256::from_bytes([2u8; 32]),
            utxo_commitment: Hash256::from_bytes([3u8; 32]),
            base_target: 1_000_000,
            generation_signature: Hash256::from_bytes([4u8; 32]),
            plot_id: Hash256::from_bytes([5u8; 32]),
            plot_pubkey: [6u8; 32],
            nonce: 42,
            scoop: [7u8; 64],
            commitment_bps: 10_000,
            vdf: VdfProofPayload {
                output: vec![0xAA; 32],
                proof: vec![0xBB; 32],
                iterations: 100,
            },
            signature: [8u8; 64],
        }
    }

    #[test]
    fn block_header_signing_hash_ignores_signature() {
        let mut h1 = sample_header(1);
        let sig_hash_before = h1.signing_hash();
        let hash_before = h1.hash();

        h1.signature = [9u8; 64];
        assert_eq!(h1.signing_hash(), sig_hash_before);
        assert_ne!(h1.hash(), hash_before);
    }

    proptest! {
        #[test]
        fn prop_block_header_roundtrip(
            height in any::<u64>(),
            timestamp in any::<u64>(),
            nonce in any::<u64>(),
            base_target in any::<u64>(),
            sig in proptest::collection::vec(any::<u8>(), 64..=64),
        ) {
            let mut h = sample_header(height);
            h.timestamp = timestamp;
            h.nonce = nonce;
            h.base_target = base_target;
            h.signature.copy_from_slice(&sig);

            let encoded = h.encode_to_vec();
            let decoded = BlockHeader::decode_exact(&encoded).unwrap();
            prop_assert_eq!(decoded, h);
        }
    }
}
