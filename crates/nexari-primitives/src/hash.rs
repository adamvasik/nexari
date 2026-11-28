//! Domain-separated BLAKE3-256 hashing primitives (NIP-001).

use crate::codec::{CodecError, Decode, Encode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::io::{Read, Write};
use std::str::FromStr;
use thiserror::Error;

/// Explicit domain-separation tags for every consensus hash context (NIP-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashDomain {
    /// Non-witness transaction identifier (`nexari.txid.v1`).
    TxId,
    /// Witness-committing transaction identifier (`nexari.wtxid.v1`).
    WTxId,
    /// Block header hash (`nexari.header.v1`).
    BlockHeader,
    /// Merkle tree leaf hash (`nexari.merkle.leaf.v1`).
    MerkleLeaf,
    /// Merkle tree internal node hash (`nexari.merkle.node.v1`).
    MerkleNode,
    /// Signature digest preimage (`nexari.sighash.v1`).
    SigHash,
    /// Deterministic plot identifier (`nexari.plot.id.v1`).
    PlotId,
    /// Plot nonce generation seed (`nexari.plot.nonce.v1`).
    PlotNonce,
    /// `PoC` challenge derivation (`nexari.poc.challenge.v1`).
    PocChallenge,
    /// Scoop quality evaluation (`nexari.poc.quality.v1`).
    PocQuality,
}

impl HashDomain {
    /// All NIP-001 hash domain variants in specification order.
    pub const ALL: [Self; 10] = [
        Self::TxId,
        Self::WTxId,
        Self::BlockHeader,
        Self::MerkleLeaf,
        Self::MerkleNode,
        Self::SigHash,
        Self::PlotId,
        Self::PlotNonce,
        Self::PocChallenge,
        Self::PocQuality,
    ];

    /// Returns the exact ASCII domain-separation prefix bytes.
    pub const fn tag(self) -> &'static [u8] {
        match self {
            Self::TxId => b"nexari.txid.v1",
            Self::WTxId => b"nexari.wtxid.v1",
            Self::BlockHeader => b"nexari.header.v1",
            Self::MerkleLeaf => b"nexari.merkle.leaf.v1",
            Self::MerkleNode => b"nexari.merkle.node.v1",
            Self::SigHash => b"nexari.sighash.v1",
            Self::PlotId => b"nexari.plot.id.v1",
            Self::PlotNonce => b"nexari.plot.nonce.v1",
            Self::PocChallenge => b"nexari.poc.challenge.v1",
            Self::PocQuality => b"nexari.poc.quality.v1",
        }
    }

    /// Returns the exact ASCII domain-separation tag as a `&'static str`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TxId => "nexari.txid.v1",
            Self::WTxId => "nexari.wtxid.v1",
            Self::BlockHeader => "nexari.header.v1",
            Self::MerkleLeaf => "nexari.merkle.leaf.v1",
            Self::MerkleNode => "nexari.merkle.node.v1",
            Self::SigHash => "nexari.sighash.v1",
            Self::PlotId => "nexari.plot.id.v1",
            Self::PlotNonce => "nexari.plot.nonce.v1",
            Self::PocChallenge => "nexari.poc.challenge.v1",
            Self::PocQuality => "nexari.poc.quality.v1",
        }
    }
}

impl fmt::Display for HashDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors when parsing a `Hash256` or `HashDomain` from text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HashParseError {
    /// Invalid hexadecimal string.
    #[error("invalid hex in Hash256: {0}")]
    InvalidHex(String),
    /// Decoded byte length was not 32 bytes.
    #[error("expected 32 bytes for Hash256, got {0}")]
    InvalidLength(usize),
    /// Unknown NIP-001 hash domain name or tag.
    #[error("unknown hash domain '{0}'")]
    UnknownDomain(String),
}

impl FromStr for HashDomain {
    type Err = HashParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "txid" | "TxId" | "nexari.txid.v1" => Ok(Self::TxId),
            "wtxid" | "WTxId" | "nexari.wtxid.v1" => Ok(Self::WTxId),
            "header" | "BlockHeader" | "nexari.header.v1" => Ok(Self::BlockHeader),
            "merkle-leaf" | "MerkleLeaf" | "nexari.merkle.leaf.v1" => Ok(Self::MerkleLeaf),
            "merkle-node" | "MerkleNode" | "nexari.merkle.node.v1" => Ok(Self::MerkleNode),
            "sighash" | "SigHash" | "nexari.sighash.v1" => Ok(Self::SigHash),
            "plot-id" | "PlotId" | "nexari.plot.id.v1" => Ok(Self::PlotId),
            "plot-nonce" | "PlotNonce" | "nexari.plot.nonce.v1" => Ok(Self::PlotNonce),
            "poc-challenge" | "PocChallenge" | "nexari.poc.challenge.v1" => Ok(Self::PocChallenge),
            "poc-quality" | "PocQuality" | "nexari.poc.quality.v1" => Ok(Self::PocQuality),
            other => Err(HashParseError::UnknownDomain(other.to_owned())),
        }
    }
}

/// A 256-bit cryptographic digest (`[u8; 32]`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    /// All-zero 256-bit hash constant.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs a `Hash256` from raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte array reference.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Computes `BLAKE3(domain.tag() || data)`.
    pub fn domain_hash(domain: HashDomain, data: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain.tag());
        hasher.update(data);
        Self(*hasher.finalize().as_bytes())
    }

    /// Computes `BLAKE3(domain.tag() || encode(item))`.
    pub fn domain_hash_encodable<T: Encode>(domain: HashDomain, item: &T) -> Self {
        let encoded = item.encode_to_vec();
        Self::domain_hash(domain, &encoded)
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({self})")
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl FromStr for Hash256 {
    type Err = HashParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = hex::decode(s.trim()).map_err(|e| HashParseError::InvalidHex(e.to_string()))?;
        if raw.len() != 32 {
            return Err(HashParseError::InvalidLength(raw.len()));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        Ok(Self(bytes))
    }
}

impl Encode for Hash256 {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.0.encode(writer)
    }
}

impl Decode for Hash256 {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        Ok(Self(<[u8; 32]>::decode(reader)?))
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            s.parse().map_err(serde::de::Error::custom)
        } else {
            let bytes = <[u8; 32]>::deserialize(deserializer)?;
            Ok(Self(bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_separation_produces_distinct_digests() {
        let payload = b"nexari";
        let h1 = Hash256::domain_hash(HashDomain::TxId, payload);
        let h2 = Hash256::domain_hash(HashDomain::WTxId, payload);
        let h3 = Hash256::domain_hash(HashDomain::BlockHeader, payload);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h2, h3);
    }

    #[test]
    fn hash256_hex_and_codec_roundtrip() {
        let h = Hash256::domain_hash(HashDomain::TxId, b"abc");
        let parsed: Hash256 = h.to_string().parse().unwrap();
        assert_eq!(h, parsed);

        let encoded = h.encode_to_vec();
        assert_eq!(encoded.len(), 32);
        assert_eq!(Hash256::decode_exact(&encoded).unwrap(), h);
    }
}
