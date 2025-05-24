//! This module provides utility functions and traits, including Merkle root calculation and save/load functionality.
use crate::sha256::Hash;
use crate::types::Transaction;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Result as IoResult, Write},
    path::Path,
};

/// Trait for objects that can be saved to and loaded from a stream or file.
pub trait Saveable
where
    Self: Sized,
{
    /// Loads an object from a reader.
    ///
    /// # Arguments
    ///
    /// * `reader` - The reader to load from.
    fn load<I: Read>(reader: I) -> IoResult<Self>;

    /// Saves an object to a writer.
    ///
    /// # Arguments
    ///
    /// * `writer` - The writer to save to.
    fn save<O: Write>(&self, writer: O) -> IoResult<()>;

    /// Saves an object to a file.
    ///
    /// # Arguments
    ///
    /// * `path` - The path to the file.
    fn save_to_file<P: AsRef<Path>>(&self, path: P) -> IoResult<()> {
        let file = File::create(&path)?;
        self.save(file)
    }

    /// Loads an object from a file.
    ///
    /// # Arguments
    ///
    /// * `path` - The path to the file.
    fn load_from_file<P: AsRef<Path>>(path: P) -> IoResult<Self> {
        let file = File::open(&path)?;
        Self::load(file)
    }
}

/// Represents the Merkle root of a list of transactions.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleRoot(Hash);

impl MerkleRoot {
    /// Calculates the Merkle root for a list of transactions.
    ///
    /// # Arguments
    ///
    /// * `transactions` - A slice of transactions.
    ///
    /// # Returns
    ///
    /// The calculated `MerkleRoot`.
    pub fn calculate(transactions: &[Transaction]) -> MerkleRoot {
        let mut layer: Vec<Hash> = vec![];

        for transaction in transactions {
            layer.push(Hash::new(transaction));
        }

        while layer.len() > 1 {
            let mut new_layer = vec![];
            for pair in layer.chunks(2) {
                let left = pair[0];

                let right = pair.get(1).unwrap_or(&pair[0]);
                new_layer.push(Hash::new(&[left, *right]));
            }
            layer = new_layer;
        }

        if layer.is_empty() {
            MerkleRoot(Hash::zero())
        } else {
            MerkleRoot(layer[0])
        }
    }
}
