//! Persistent storage record types for UTXOs, undo blocks, and block indices.

use nexari_primitives::codec::{CodecError, Decode, Encode, decode_vec, encode_vec};
use nexari_primitives::{Block, BlockHeader, OutPoint, TxOut};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// Maximum entries permitted in a single [`BlockUndo`] record.
pub const MAX_UNDO_ENTRIES: usize = 200_000;

/// Stored unspent transaction output with confirmation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    /// Underlying transaction output.
    pub output: TxOut,
    /// Block height at which this UTXO was created.
    pub height: u64,
    /// Whether this UTXO originated from a coinbase transaction.
    pub is_coinbase: bool,
}

impl Encode for UtxoEntry {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.output.encode(writer)?;
        self.height.encode(writer)?;
        self.is_coinbase.encode(writer)?;
        Ok(())
    }
}

impl Decode for UtxoEntry {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let output = TxOut::decode(reader)?;
        let height = u64::decode(reader)?;
        let is_coinbase = bool::decode(reader)?;
        Ok(Self {
            output,
            height,
            is_coinbase,
        })
    }
}

/// Single spent UTXO snapshot stored inside a [`BlockUndo`] for atomic disconnect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoEntry {
    /// Outpoint spent by the block.
    pub outpoint: OutPoint,
    /// Full prior UTXO entry before it was spent.
    pub utxo: UtxoEntry,
}

impl Encode for UndoEntry {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.outpoint.encode(writer)?;
        self.utxo.encode(writer)?;
        Ok(())
    }
}

impl Decode for UndoEntry {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let outpoint = OutPoint::decode(reader)?;
        let utxo = UtxoEntry::decode(reader)?;
        Ok(Self { outpoint, utxo })
    }
}

/// Reversible state delta generated when connecting a block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndo {
    /// UTXOs consumed by non-coinbase inputs in this block.
    pub spent_utxos: Vec<UndoEntry>,
    /// Outpoints newly created by transactions in this block.
    pub created_outpoints: Vec<OutPoint>,
}

impl Encode for BlockUndo {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        encode_vec(&self.spent_utxos, MAX_UNDO_ENTRIES, writer)?;
        encode_vec(&self.created_outpoints, MAX_UNDO_ENTRIES, writer)?;
        Ok(())
    }
}

impl Decode for BlockUndo {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let spent_utxos = decode_vec(MAX_UNDO_ENTRIES, reader)?;
        let created_outpoints = decode_vec(MAX_UNDO_ENTRIES, reader)?;
        Ok(Self {
            spent_utxos,
            created_outpoints,
        })
    }
}

/// Indexed block metadata stored for main-chain and side-chain blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockIndexEntry {
    /// Consensus block header.
    pub header: BlockHeader,
    /// Block height (`0` = genesis).
    pub height: u64,
    /// Cumulative capacity-time chainwork up to and including this block.
    pub cumulative_work: u128,
    /// Whether this block currently belongs to the active canonical chain.
    pub is_on_main_chain: bool,
    /// Whether full block body bytes are persisted in `BLOCKS`.
    pub has_block_data: bool,
}

impl Encode for BlockIndexEntry {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.header.encode(writer)?;
        self.height.encode(writer)?;
        self.cumulative_work.encode(writer)?;
        self.is_on_main_chain.encode(writer)?;
        self.has_block_data.encode(writer)?;
        Ok(())
    }
}

impl Decode for BlockIndexEntry {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let header = BlockHeader::decode(reader)?;
        let height = u64::decode(reader)?;
        let cumulative_work = u128::decode(reader)?;
        let is_on_main_chain = bool::decode(reader)?;
        let has_block_data = bool::decode(reader)?;
        Ok(Self {
            header,
            height,
            cumulative_work,
            is_on_main_chain,
            has_block_data,
        })
    }
}

/// Atomic state transition bundle for connecting a validated block to the active tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectStep {
    /// Full validated block.
    pub block: Block,
    /// Block index metadata (`is_on_main_chain` will be recorded as `true`).
    pub index: BlockIndexEntry,
    /// Undo record enabling exact rollback.
    pub undo: BlockUndo,
    /// UTXOs created by this block (net of intra-block spends).
    pub utxos_to_add: Vec<(OutPoint, UtxoEntry)>,
    /// Existing UTXOs consumed by this block.
    pub utxos_to_remove: Vec<OutPoint>,
}
