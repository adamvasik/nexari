//! This module provides SHA256 hashing functionality.
use crate::U256;
use serde::{Deserialize, Serialize};
use sha256::digest;
use std::fmt;

/// Represents a SHA256 hash.
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq, Hash)]
pub struct Hash(U256);

impl Hash {
    /// Creates a new SHA256 hash from the given data.
    ///
    /// # Arguments
    ///
    /// * `data` - The data to hash.
    ///
    /// # Panics
    ///
    /// Panics if serialization of data fails.
    ///
    /// # Returns
    ///
    /// A new `Hash` instance.
    pub fn new<T: serde::Serialize>(data: &T) -> Self {
        let mut serialized: Vec<u8> = vec![];

        if let Err(e) = ciborium::into_writer(data, &mut serialized) {
            panic!(
                "Failed to serialize data: {:?}. \
                               This should not happen",
                e
            );
        }

        let hash = digest(&serialized);
        let hash_bytes = hex::decode(hash).unwrap();
        let hash_array: [u8; 32] = hash_bytes.as_slice().try_into().unwrap();
        Hash(U256::from(hash_array))
    }

    /// Checks if the hash matches the given target.
    ///
    /// # Arguments
    ///
    /// * `target` - The target to match against.
    ///
    /// # Returns
    ///
    /// `true` if the hash is less than or equal to the target, `false` otherwise.
    pub fn match_target(self, target: U256) -> bool {
        self.0 <= target
    }

    /// Returns a zero hash.
    pub fn zero() -> Self {
        Hash(U256::zero())
    }

    /// Returns the hash as a byte array.
    pub fn as_bytes(&self) -> [u8; 32] {
        let mut bytes: Vec<u8> = vec![0; 32];
        self.0.to_little_endian(&mut bytes);
        bytes.as_slice().try_into().unwrap()
    }
}

impl fmt::Display for Hash {
    /// Formats the hash as a hexadecimal string.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::U256;

    #[test]
    fn test_hash_consistency() {
        let data = "test data";
        let hash1 = Hash::new(&data);
        let hash2 = Hash::new(&data);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_hash_different_data() {
        let data1 = "test data 1";
        let data2 = "test data 2";
        let hash1 = Hash::new(&data1);
        let hash2 = Hash::new(&data2);
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_hash_empty_data() {
        let data = "";
        let hash = Hash::new(&data);
        // Check that the hash is not zero (or some other default value)
        assert_ne!(hash, Hash::zero());
    }

    #[test]
    fn test_match_target() {
        let hash = Hash::new(&"test data");
        let target1 = U256::max_value();
        let target2 = U256::zero();
        assert!(hash.match_target(target1));
        assert!(!hash.match_target(target2));
    }

    #[test]
    fn test_zero_hash() {
        let zero_hash = Hash::zero();
        let expected_hash = Hash(U256::zero());
        assert_eq!(zero_hash, expected_hash);
    }

    #[test]
    fn test_as_bytes() {
        let data = "test data";
        let hash = Hash::new(&data);
        let bytes = hash.as_bytes();
        assert_eq!(bytes.len(), 32);
        // Check that the byte array is not all zeros
        assert!(bytes.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_hash_display() {
        let data = "test data";
        let hash = Hash::new(&data);
        let display_str = format!("{}", hash);
        // Check that the string is not empty and does not contain invalid characters
        assert!(!display_str.is_empty());
        assert!(display_str.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
