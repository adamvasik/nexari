//! Compact block encoding, header-first sync messages, and bounded-frame `libp2p` codec (NIP-005).

use async_trait::async_trait;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{StreamProtocol, request_response};
use nexari_primitives::{
    Block, BlockHeader, CodecError, CompactSize, Decode, Encode, Hash256, MAX_BLOCK_TXS,
    Transaction, decode_vec, encode_vec,
};
use std::collections::HashMap;
use std::io::{self, Cursor, Read, Write};

use crate::MAX_P2P_MESSAGE_BYTES;

/// Maximum headers returned in a single `/nexari/sync/1.0.0` `Headers` response.
pub const MAX_HEADERS_PER_MSG: usize = 512;

/// Maximum full blocks returned in a single `/nexari/sync/1.0.0` `Blocks` response.
pub const MAX_BLOCKS_PER_MSG: usize = 16;

/// Short 6-byte transaction identifier derived from `(txid, short_salt)` for compact block relay.
pub type ShortTxId = [u8; 6];

/// Computes the 6-byte short transaction identifier for compact block relay.
#[must_use]
pub fn compute_short_txid(txid: &Hash256, salt: &[u8; 16]) -> ShortTxId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nexari-compact-txid");
    hasher.update(salt);
    hasher.update(&txid.0);
    let digest = hasher.finalize();
    let mut short = [0u8; 6];
    short.copy_from_slice(&digest.as_bytes()[..6]);
    short
}

/// Compact block relay payload transmitting header, short transaction IDs, and prefilled transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlock {
    /// Full consensus block header.
    pub header: BlockHeader,
    /// Random salt preventing short-ID collision attacks.
    pub short_salt: [u8; 16],
    /// Ordered 6-byte short IDs for every transaction slot in the block.
    pub short_ids: Vec<ShortTxId>,
    /// Prefilled `(tx_index, transaction)` pairs (always includes slot `0`, the coinbase).
    pub prefilled_txs: Vec<(u32, Transaction)>,
}

impl CompactBlock {
    /// Builds a [`CompactBlock`] from a full [`Block`], prefilling the coinbase transaction.
    #[must_use]
    pub fn from_block(block: &Block, short_salt: [u8; 16]) -> Self {
        let short_ids = block
            .transactions
            .iter()
            .map(|tx| compute_short_txid(&tx.txid(), &short_salt))
            .collect();
        let prefilled_txs = block
            .transactions
            .first()
            .map(|cb| vec![(0, cb.clone())])
            .unwrap_or_default();
        Self {
            header: block.header.clone(),
            short_salt,
            short_ids,
            prefilled_txs,
        }
    }

    /// Reconstructs a full [`Block`] using prefilled transactions and a `mempool_txs` lookup.
    ///
    /// Returns `Ok(missing_indices)` when some short IDs are not found in `mempool_txs`.
    pub fn reconstruct<'a>(
        &self,
        mempool_txs: impl IntoIterator<Item = &'a Transaction>,
    ) -> Result<Block, Vec<u32>> {
        let mut by_short: HashMap<ShortTxId, &'a Transaction> = HashMap::new();
        for tx in mempool_txs {
            by_short.insert(compute_short_txid(&tx.txid(), &self.short_salt), tx);
        }

        let mut slots: Vec<Option<Transaction>> = vec![None; self.short_ids.len()];
        for (idx, tx) in &self.prefilled_txs {
            if let Some(slot) = slots.get_mut(*idx as usize) {
                *slot = Some(tx.clone());
            }
        }

        let mut missing = Vec::new();
        for (idx, short) in self.short_ids.iter().enumerate() {
            if slots[idx].is_none() {
                if let Some(tx) = by_short.get(short) {
                    slots[idx] = Some((*tx).clone());
                } else if let Ok(idx_u32) = u32::try_from(idx) {
                    missing.push(idx_u32);
                }
            }
        }

        if !missing.is_empty() {
            return Err(missing);
        }

        let transactions = slots.into_iter().flatten().collect();
        Ok(Block {
            header: self.header.clone(),
            transactions,
        })
    }
}

impl Encode for CompactBlock {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.header.encode(writer)?;
        writer.write_all(&self.short_salt)?;
        CompactSize(self.short_ids.len() as u64).encode(writer)?;
        if self.short_ids.len() > MAX_BLOCK_TXS {
            return Err(CodecError::LengthExceedsLimit {
                len: self.short_ids.len() as u64,
                max: MAX_BLOCK_TXS,
            });
        }
        for id in &self.short_ids {
            writer.write_all(id)?;
        }
        CompactSize(self.prefilled_txs.len() as u64).encode(writer)?;
        if self.prefilled_txs.len() > MAX_BLOCK_TXS {
            return Err(CodecError::LengthExceedsLimit {
                len: self.prefilled_txs.len() as u64,
                max: MAX_BLOCK_TXS,
            });
        }
        for (idx, tx) in &self.prefilled_txs {
            idx.encode(writer)?;
            tx.encode(writer)?;
        }
        Ok(())
    }
}

impl Decode for CompactBlock {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let header = BlockHeader::decode(reader)?;
        let mut short_salt = [0u8; 16];
        reader.read_exact(&mut short_salt)?;
        let short_len = CompactSize::decode(reader)?.0;
        let short_count =
            usize::try_from(short_len).map_err(|_| CodecError::LengthExceedsLimit {
                len: short_len,
                max: MAX_BLOCK_TXS,
            })?;
        if short_count > MAX_BLOCK_TXS {
            return Err(CodecError::LengthExceedsLimit {
                len: short_len,
                max: MAX_BLOCK_TXS,
            });
        }
        let mut short_ids = Vec::with_capacity(short_count);
        for _ in 0..short_count {
            let mut id = [0u8; 6];
            reader.read_exact(&mut id)?;
            short_ids.push(id);
        }

        let pre_len = CompactSize::decode(reader)?.0;
        let pre_count = usize::try_from(pre_len).map_err(|_| CodecError::LengthExceedsLimit {
            len: pre_len,
            max: MAX_BLOCK_TXS,
        })?;
        if pre_count > MAX_BLOCK_TXS {
            return Err(CodecError::LengthExceedsLimit {
                len: pre_len,
                max: MAX_BLOCK_TXS,
            });
        }
        let mut prefilled_txs = Vec::with_capacity(pre_count);
        for _ in 0..pre_count {
            let idx = u32::decode(reader)?;
            let tx = Transaction::decode(reader)?;
            prefilled_txs.push((idx, tx));
        }
        Ok(Self {
            header,
            short_salt,
            short_ids,
            prefilled_txs,
        })
    }
}

/// Header-first synchronization and compact-block fallback requests (`/nexari/sync/1.0.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRequest {
    /// Request headers following the first matching block hash in `locator`.
    GetHeaders {
        /// Chain locator hashes ordered newest-to-oldest (genesis last).
        locator: Vec<Hash256>,
        /// Optional stop hash (or `Hash256::ZERO` for maximum batch).
        stop_hash: Hash256,
    },
    /// Request full serialized blocks by hash.
    GetBlocks {
        /// Requested block header hashes.
        hashes: Vec<Hash256>,
    },
    /// Request missing transactions from a compact block by `(block_hash, tx_indices)`.
    GetBlockTxn {
        /// Target block hash.
        block_hash: Hash256,
        /// Missing transaction slot indices.
        indices: Vec<u32>,
    },
}

/// Responses paired with [`SyncRequest`] over `/nexari/sync/1.0.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncResponse {
    /// Batch of contiguous block headers.
    Headers(Vec<BlockHeader>),
    /// Batch of full blocks.
    Blocks(Vec<Block>),
    /// Requested missing transactions for a compact block.
    BlockTxn {
        /// Target block hash.
        block_hash: Hash256,
        /// Requested transactions in order.
        txs: Vec<Transaction>,
    },
}

impl Encode for SyncRequest {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        match self {
            Self::GetHeaders { locator, stop_hash } => {
                0u8.encode(writer)?;
                encode_vec(locator, MAX_HEADERS_PER_MSG, writer)?;
                stop_hash.encode(writer)?;
            }
            Self::GetBlocks { hashes } => {
                1u8.encode(writer)?;
                encode_vec(hashes, MAX_BLOCKS_PER_MSG, writer)?;
            }
            Self::GetBlockTxn {
                block_hash,
                indices,
            } => {
                2u8.encode(writer)?;
                block_hash.encode(writer)?;
                encode_vec(indices, MAX_BLOCK_TXS, writer)?;
            }
        }
        Ok(())
    }
}

impl Decode for SyncRequest {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let tag = u8::decode(reader)?;
        match tag {
            0 => Ok(Self::GetHeaders {
                locator: decode_vec(MAX_HEADERS_PER_MSG, reader)?,
                stop_hash: Hash256::decode(reader)?,
            }),
            1 => Ok(Self::GetBlocks {
                hashes: decode_vec(MAX_BLOCKS_PER_MSG, reader)?,
            }),
            2 => Ok(Self::GetBlockTxn {
                block_hash: Hash256::decode(reader)?,
                indices: decode_vec(MAX_BLOCK_TXS, reader)?,
            }),
            other => Err(CodecError::InvalidEnumTag(other)),
        }
    }
}

impl Encode for SyncResponse {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        match self {
            Self::Headers(headers) => {
                0u8.encode(writer)?;
                encode_vec(headers, MAX_HEADERS_PER_MSG, writer)?;
            }
            Self::Blocks(blocks) => {
                1u8.encode(writer)?;
                encode_vec(blocks, MAX_BLOCKS_PER_MSG, writer)?;
            }
            Self::BlockTxn { block_hash, txs } => {
                2u8.encode(writer)?;
                block_hash.encode(writer)?;
                encode_vec(txs, MAX_BLOCK_TXS, writer)?;
            }
        }
        Ok(())
    }
}

impl Decode for SyncResponse {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let tag = u8::decode(reader)?;
        match tag {
            0 => Ok(Self::Headers(decode_vec(MAX_HEADERS_PER_MSG, reader)?)),
            1 => Ok(Self::Blocks(decode_vec(MAX_BLOCKS_PER_MSG, reader)?)),
            2 => Ok(Self::BlockTxn {
                block_hash: Hash256::decode(reader)?,
                txs: decode_vec(MAX_BLOCK_TXS, reader)?,
            }),
            other => Err(CodecError::InvalidEnumTag(other)),
        }
    }
}

/// Length-prefixed binary `libp2p` codec enforcing [`MAX_P2P_MESSAGE_BYTES`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NexariSyncCodec;

async fn read_framed<T, D>(io: &mut T) -> io::Result<D>
where
    T: AsyncRead + Unpin + Send,
    D: Decode,
{
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_P2P_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {frame_len} out of bounds (max {MAX_P2P_MESSAGE_BYTES})"),
        ));
    }
    let mut payload = vec![0u8; frame_len];
    io.read_exact(&mut payload).await?;
    let mut cursor = Cursor::new(payload);
    let value = D::decode(&mut cursor)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let expected_len = u64::try_from(cursor.get_ref().len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    if cursor.position() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in P2P sync frame",
        ));
    }
    Ok(value)
}

async fn write_framed<T, E>(io: &mut T, msg: &E) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
    E: Encode,
{
    let bytes = msg.encode_to_vec();
    if bytes.len() > MAX_P2P_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "encoded frame {} exceeds {MAX_P2P_MESSAGE_BYTES}",
                bytes.len()
            ),
        ));
    }
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large for u32"))?;
    io.write_all(&len_u32.to_le_bytes()).await?;
    io.write_all(&bytes).await?;
    io.flush().await?;
    Ok(())
}

#[async_trait]
impl request_response::Codec for NexariSyncCodec {
    type Protocol = StreamProtocol;
    type Request = SyncRequest;
    type Response = SyncResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed(io).await
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed(io).await
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed(io, &req).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed(io, &res).await
    }
}
