//! Standard `SHA-256` and `HASH160` helpers for `NexScript` compatibility opcodes.

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Computes `SHA-256(data)`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes `RIPEMD-160(SHA-256(data))`.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    Ripemd160::digest(sha).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash160_matches_standard_vectors() {
        let empty = hash160(b"");
        assert_eq!(
            hex::encode(empty),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );

        let hello = hash160(b"hello world");
        assert_eq!(
            hex::encode(hello),
            "d7d5ee7824ff93f94c3055af9382c86c68b5ca92"
        );
    }
}
