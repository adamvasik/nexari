use serde::{Deserialize, Serialize};
use uint::construct_uint;

construct_uint! {
    #[derive(Serialize, Deserialize)]
    pub struct U256(4);
}

/// This crate implements a simplified version of the Bitcoin protocol.
/// It includes functionalities for cryptographic operations, network communication,
/// and data structures for blocks, transactions, and the blockchain.
/// Represents an unsigned 256-bit integer.
/// It consists of 4 x 64-bit words.
/// Initial reward in Bitcoin - multiply by 10^8 to get Satoshis.
pub const INITIAL_REWARD: u64 = 50;
/// Halving interval in blocks.
pub const HALVING_INTERVAL: u64 = 210;
/// Ideal block time in seconds.
pub const IDEAL_BLOCK_TIME: u64 = 10;
/// Minimum target value for proof-of-work.
pub const MIN_TARGET: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_FFFF_FFFF_FFFF,
]);
/// Difficulty update interval in blocks.
pub const DIFFICULTY_UPDATE_INTERVAL: u64 = 50;

/// Maximum age of a transaction in the mempool in seconds.
pub const MAX_MEMPOOL_TRANSACTION_AGE: u64 = 600;

/// Maximum number of transactions per block.
pub const BLOCK_TRANSACTION_CAP: usize = 20;

/// Module for cryptographic operations.
pub mod crypto;
/// Module for custom error types.
pub mod custom_error;
/// Module for network communication.
pub mod network;
/// Module for SHA256 hashing.
pub mod sha256;
/// Module for data types used in the Bitcoin protocol.
pub mod types;
/// Module for utility functions.
pub mod utils;
