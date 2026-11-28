#![forbid(unsafe_code)]
//! Core consensus primitives for Nexari v2 (NIP-001, NIP-002, NIP-003).

pub mod address;
pub mod amount;
pub mod block;
pub mod codec;
pub mod hash;
pub mod network;
pub mod outpoint;
pub mod transaction;

pub use address::{ADDRESS_VERSION_V1, Address, AddressError};
pub use amount::{Amount, AmountError, NEXA_PER_NEX};
pub use block::{Block, BlockHeader, MAX_BLOCK_TXS, MAX_VDF_BYTES, VdfProofPayload};
pub use codec::{
    CodecError, CompactSize, Decode, Encode, MAX_CODEC_VEC_LEN, decode_vec, encode_vec,
};
pub use hash::{Hash256, HashDomain, HashParseError};
pub use network::{Network, NetworkParams, NetworkParseError};
pub use outpoint::{AssetId, OutPoint};
pub use transaction::{
    AssetAmount, MAX_ASSETS_PER_OUTPUT, MAX_TX_INPUTS, MAX_TX_OUTPUTS, MAX_WITNESS_ITEMS,
    Transaction, TxIn, TxOut, Witness,
};
