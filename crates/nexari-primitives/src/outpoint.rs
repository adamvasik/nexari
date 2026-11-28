//! UTXO outpoint and native asset identifier primitives (NIP-003).

use crate::codec::{CodecError, Decode, Encode};
use crate::hash::Hash256;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// First-class native asset identifier derived from a minting policy hash.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct AssetId(pub Hash256);

impl Encode for AssetId {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.0.encode(writer)
    }
}

impl Decode for AssetId {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        Ok(Self(Hash256::decode(reader)?))
    }
}

/// Unique reference to a specific output (`vout`) of a previous transaction (`txid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    /// Non-witness transaction ID containing the referenced output.
    pub txid: Hash256,
    /// Zero-based output index within that transaction.
    pub vout: u32,
}

impl OutPoint {
    /// Sentinel outpoint used by coinbase transaction inputs.
    pub const COINBASE: Self = Self {
        txid: Hash256::ZERO,
        vout: u32::MAX,
    };

    /// Returns `true` if this outpoint is the coinbase null sentinel.
    pub fn is_coinbase(&self) -> bool {
        *self == Self::COINBASE
    }
}

impl Encode for OutPoint {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.txid.encode(writer)?;
        self.vout.encode(writer)?;
        Ok(())
    }
}

impl Decode for OutPoint {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let txid = Hash256::decode(reader)?;
        let vout = u32::decode(reader)?;
        Ok(Self { txid, vout })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HashDomain;

    #[test]
    fn outpoint_coinbase_and_codec_roundtrip() {
        assert!(OutPoint::COINBASE.is_coinbase());
        let cb_encoded = OutPoint::COINBASE.encode_to_vec();
        assert_eq!(cb_encoded.len(), 36);
        assert_eq!(
            OutPoint::decode_exact(&cb_encoded).unwrap(),
            OutPoint::COINBASE
        );

        let regular = OutPoint {
            txid: Hash256::domain_hash(HashDomain::TxId, b"tx1"),
            vout: 2,
        };
        assert!(!regular.is_coinbase());
        let reg_encoded = regular.encode_to_vec();
        assert_eq!(OutPoint::decode_exact(&reg_encoded).unwrap(), regular);
    }
}
