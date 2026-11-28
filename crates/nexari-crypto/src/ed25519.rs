//! Strict Ed25519 signing, verification, and batch signature verification.

use crate::CryptoError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use nexari_primitives::Hash256;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;

/// 32-byte compressed Ed25519 public key wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKeyBytes(pub [u8; 32]);

/// 64-byte Ed25519 signature wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureBytes(pub [u8; 64]);

/// Signature verification interface.
pub trait SignatureScheme {
    /// Verifies `signature` over `digest` against `public_key`.
    fn verify(
        public_key: &PublicKeyBytes,
        digest: &Hash256,
        signature: &SignatureBytes,
    ) -> Result<(), CryptoError>;
}

/// Zeroize-on-drop Ed25519 signing key with redacted `Debug` formatting.
#[derive(Clone)]
pub struct SecretKey {
    inner: SigningKey,
}

impl SecretKey {
    /// Generates a fresh cryptographic Ed25519 secret key from OS entropy.
    pub fn generate() -> Self {
        Self {
            inner: SigningKey::generate(&mut OsRng),
        }
    }

    /// Constructs a [`SecretKey`] from raw 32-byte seed material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            inner: SigningKey::from_bytes(&bytes),
        }
    }

    /// Exports the raw 32-byte secret scalar seed.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// Derives the corresponding 32-byte Ed25519 public key.
    pub fn public_key(&self) -> PublicKeyBytes {
        PublicKeyBytes(self.inner.verifying_key().to_bytes())
    }

    /// Signs `digest` deterministically (RFC 8032).
    pub fn sign(&self, digest: &Hash256) -> SignatureBytes {
        let sig: Signature = self.inner.sign(digest.as_bytes());
        SignatureBytes(sig.to_bytes())
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Strict Ed25519 signature verification scheme (`verify_strict`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Ed25519Scheme;

impl SignatureScheme for Ed25519Scheme {
    fn verify(
        public_key: &PublicKeyBytes,
        digest: &Hash256,
        signature: &SignatureBytes,
    ) -> Result<(), CryptoError> {
        let vk =
            VerifyingKey::from_bytes(&public_key.0).map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&signature.0);
        vk.verify_strict(digest.as_bytes(), &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// Batch-verifies `(public_key, digest, signature)` tuples in one multi-scalar multiplication.
pub fn verify_batch(
    items: &[(PublicKeyBytes, Hash256, SignatureBytes)],
) -> Result<(), CryptoError> {
    if items.is_empty() {
        return Ok(());
    }

    let mut keys = Vec::with_capacity(items.len());
    let mut sigs = Vec::with_capacity(items.len());
    let mut msgs = Vec::with_capacity(items.len());

    for (pk, digest, sig) in items {
        let vk = VerifyingKey::from_bytes(&pk.0).map_err(|_| CryptoError::InvalidPublicKey)?;
        keys.push(vk);
        sigs.push(Signature::from_bytes(&sig.0));
        msgs.push(digest.as_bytes().as_slice());
    }

    ed25519_dalek::verify_batch(&msgs, &sigs, &keys)
        .map_err(|_| CryptoError::BatchVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexari_primitives::HashDomain;
    use proptest::prelude::*;

    #[test]
    fn ed25519_sign_verify_and_batch() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let d1 = Hash256::domain_hash(HashDomain::SigHash, b"msg1");
        let d2 = Hash256::domain_hash(HashDomain::SigHash, b"msg2");

        let sig1 = sk1.sign(&d1);
        let sig2 = sk2.sign(&d2);

        assert!(Ed25519Scheme::verify(&sk1.public_key(), &d1, &sig1).is_ok());
        assert!(Ed25519Scheme::verify(&sk2.public_key(), &d2, &sig2).is_ok());
        assert_eq!(
            Ed25519Scheme::verify(&sk1.public_key(), &d2, &sig1),
            Err(CryptoError::InvalidSignature)
        );

        let batch = vec![(sk1.public_key(), d1, sig1), (sk2.public_key(), d2, sig2)];
        assert!(verify_batch(&batch).is_ok());

        let mut bad_sig = sig2;
        bad_sig.0[0] ^= 0x01;
        let bad_batch = vec![
            (sk1.public_key(), d1, sig1),
            (sk2.public_key(), d2, bad_sig),
        ];
        assert_eq!(
            verify_batch(&bad_batch),
            Err(CryptoError::BatchVerificationFailed)
        );
    }

    #[test]
    fn secret_key_debug_is_redacted() {
        let sk = SecretKey::from_bytes([7u8; 32]);
        assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
    }

    proptest! {
        #[test]
        fn prop_sign_and_tamper(seed in any::<[u8; 32]>(), msg in any::<[u8; 32]>(), flip_idx in 0usize..64) {
            let sk = SecretKey::from_bytes(seed);
            let digest = Hash256::from_bytes(msg);
            let sig = sk.sign(&digest);
            prop_assert!(Ed25519Scheme::verify(&sk.public_key(), &digest, &sig).is_ok());

            let mut tampered = sig;
            tampered.0[flip_idx] ^= 0x80;
            prop_assert!(Ed25519Scheme::verify(&sk.public_key(), &digest, &tampered).is_err());
        }
    }
}
