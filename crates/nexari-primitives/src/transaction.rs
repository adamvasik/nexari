//! Witness-separated `eUTXO` transaction types and native asset payloads (NIP-003).

use crate::amount::Amount;
use crate::codec::{CodecError, Decode, Encode, decode_vec, encode_vec};
use crate::hash::{Hash256, HashDomain};
use crate::outpoint::{AssetId, OutPoint};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// Maximum inputs allowed in a single transaction.
pub const MAX_TX_INPUTS: usize = 4_096;

/// Maximum outputs allowed in a single transaction.
pub const MAX_TX_OUTPUTS: usize = 4_096;

/// Maximum native asset entries allowed on a single output.
pub const MAX_ASSETS_PER_OUTPUT: usize = 64;

/// Maximum witness stack items allowed per input witness.
pub const MAX_WITNESS_ITEMS: usize = 256;

/// A native asset balance attached to a [`TxOut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AssetAmount {
    /// Policy-derived identifier of the native asset.
    pub asset_id: AssetId,
    /// Token quantity in base units.
    pub amount: u64,
}

impl Encode for AssetAmount {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.asset_id.encode(writer)?;
        self.amount.encode(writer)?;
        Ok(())
    }
}

impl Decode for AssetAmount {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let asset_id = AssetId::decode(reader)?;
        let amount = u64::decode(reader)?;
        Ok(Self { asset_id, amount })
    }
}

/// A transaction input referencing an existing [`OutPoint`] and sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxIn {
    /// Unspent output being consumed (or [`OutPoint::COINBASE`]).
    pub prevout: OutPoint,
    /// Relative timelock / RBF sequence number.
    pub sequence: u32,
}

impl Encode for TxIn {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.prevout.encode(writer)?;
        self.sequence.encode(writer)?;
        Ok(())
    }
}

impl Decode for TxIn {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let prevout = OutPoint::decode(reader)?;
        let sequence = u32::decode(reader)?;
        Ok(Self { prevout, sequence })
    }
}

/// A transaction output locking `NEX` and optional native assets to a script commitment.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxOut {
    /// Native `NEX` amount in `nexa`.
    pub value: Amount,
    /// 32-byte Taproot/MAST or script commitment.
    pub script_commitment: Hash256,
    /// Optional native assets carried by this UTXO.
    pub assets: Vec<AssetAmount>,
    /// Optional state datum commitment hash.
    pub datum_hash: Option<Hash256>,
}

impl Encode for TxOut {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.value.encode(writer)?;
        self.script_commitment.encode(writer)?;
        encode_vec(&self.assets, MAX_ASSETS_PER_OUTPUT, writer)?;
        self.datum_hash.encode(writer)?;
        Ok(())
    }
}

impl Decode for TxOut {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let value = Amount::decode(reader)?;
        let script_commitment = Hash256::decode(reader)?;
        let assets = decode_vec(MAX_ASSETS_PER_OUTPUT, reader)?;
        let datum_hash = Option::<Hash256>::decode(reader)?;
        Ok(Self {
            value,
            script_commitment,
            assets,
            datum_hash,
        })
    }
}

/// SegWit-style witness stack items for a single transaction input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Witness {
    /// Raw byte items supplied for unlocking the corresponding input.
    pub items: Vec<Vec<u8>>,
}

impl Encode for Witness {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        encode_vec(&self.items, MAX_WITNESS_ITEMS, writer)
    }
}

impl Decode for Witness {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let items = decode_vec(MAX_WITNESS_ITEMS, reader)?;
        Ok(Self { items })
    }
}

/// Canonical `eUTXO` transaction with witness separation (`TxId` vs `WTxId`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Transaction {
    /// Transaction format version (`1`).
    pub version: u32,
    /// Consumed inputs.
    pub inputs: Vec<TxIn>,
    /// Newly created outputs.
    pub outputs: Vec<TxOut>,
    /// Absolute locktime (block height or UNIX timestamp).
    pub lock_time: u32,
    /// Input witnesses (1:1 with `inputs` for standard spends).
    pub witnesses: Vec<Witness>,
}

impl Transaction {
    /// Encodes the non-witness core fields (`version`, `inputs`, `outputs`, `lock_time`).
    pub fn encode_core<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.version.encode(writer)?;
        encode_vec(&self.inputs, MAX_TX_INPUTS, writer)?;
        encode_vec(&self.outputs, MAX_TX_OUTPUTS, writer)?;
        self.lock_time.encode(writer)?;
        Ok(())
    }

    /// Encodes the non-witness core fields into a newly allocated byte vector.
    pub fn encode_core_to_vec(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode_core(&mut buf)
            .expect("encoding core transaction to Vec<u8> should not fail");
        buf
    }

    /// Computes the non-witness transaction identifier (`TxId`, malleable-free).
    pub fn txid(&self) -> Hash256 {
        Hash256::domain_hash(HashDomain::TxId, &self.encode_core_to_vec())
    }

    /// Computes the witness-committing transaction identifier (`WTxId`).
    pub fn wtxid(&self) -> Hash256 {
        Hash256::domain_hash_encodable(HashDomain::WTxId, self)
    }

    /// Returns `true` if this transaction is a single-input coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prevout.is_coinbase()
    }

    /// Constructs a canonical coinbase transaction for `height` paying `outputs`.
    pub fn new_coinbase(height: u64, outputs: Vec<TxOut>) -> Self {
        let height_bytes = height.to_le_bytes().to_vec();
        Self {
            version: 1,
            inputs: vec![TxIn {
                prevout: OutPoint::COINBASE,
                sequence: u32::MAX,
            }],
            outputs,
            lock_time: u32::try_from(height).unwrap_or(u32::MAX),
            witnesses: vec![Witness {
                items: vec![height_bytes],
            }],
        }
    }
}

impl Encode for Transaction {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.encode_core(writer)?;
        encode_vec(&self.witnesses, MAX_TX_INPUTS, writer)?;
        Ok(())
    }
}

impl Decode for Transaction {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let version = u32::decode(reader)?;
        let inputs = decode_vec(MAX_TX_INPUTS, reader)?;
        let outputs = decode_vec(MAX_TX_OUTPUTS, reader)?;
        let lock_time = u32::decode(reader)?;
        let witnesses = decode_vec(MAX_TX_INPUTS, reader)?;
        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time,
            witnesses,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn txid_ignores_witness_while_wtxid_commits_to_it() {
        let out = TxOut {
            value: Amount::from_nex(10).unwrap(),
            script_commitment: Hash256::domain_hash(HashDomain::SigHash, b"pk"),
            assets: vec![AssetAmount {
                asset_id: AssetId(Hash256::from_bytes([9u8; 32])),
                amount: 42,
            }],
            datum_hash: Some(Hash256::from_bytes([3u8; 32])),
        };
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: Hash256::from_bytes([1u8; 32]),
                    vout: 0,
                },
                sequence: u32::MAX,
            }],
            outputs: vec![out],
            lock_time: 0,
            witnesses: vec![Witness {
                items: vec![vec![0xAA, 0xBB]],
            }],
        };

        let txid_before = tx.txid();
        let wtxid_before = tx.wtxid();

        tx.witnesses[0].items[0] = vec![0xCC, 0xDD];

        assert_eq!(tx.txid(), txid_before);
        assert_ne!(tx.wtxid(), wtxid_before);
    }

    #[test]
    fn coinbase_txid_is_unique_per_height() {
        let out = TxOut {
            value: Amount::from_nex(25).unwrap(),
            script_commitment: Hash256::ZERO,
            assets: Vec::new(),
            datum_hash: None,
        };
        let cb0 = Transaction::new_coinbase(0, vec![out.clone()]);
        let cb1 = Transaction::new_coinbase(1, vec![out]);
        assert!(cb0.is_coinbase());
        assert!(cb1.is_coinbase());
        assert_ne!(cb0.txid(), cb1.txid());
    }

    proptest! {
        #[test]
        fn prop_transaction_codec_roundtrip(
            version in any::<u32>(),
            lock_time in any::<u32>(),
            sequence in any::<u32>(),
            value in any::<u64>(),
            txid_bytes in any::<[u8; 32]>(),
            commitment_bytes in any::<[u8; 32]>(),
            witness_item in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let tx = Transaction {
                version,
                inputs: vec![TxIn {
                    prevout: OutPoint {
                        txid: Hash256::from_bytes(txid_bytes),
                        vout: 0,
                    },
                    sequence,
                }],
                outputs: vec![TxOut {
                    value: Amount::from_nexa(value),
                    script_commitment: Hash256::from_bytes(commitment_bytes),
                    assets: Vec::new(),
                    datum_hash: None,
                }],
                lock_time,
                witnesses: vec![Witness {
                    items: vec![witness_item],
                }],
            };
            let encoded = tx.encode_to_vec();
            let decoded = Transaction::decode_exact(&encoded).unwrap();
            prop_assert_eq!(decoded, tx);
        }
    }
}
