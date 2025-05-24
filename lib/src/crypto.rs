//! This module handles cryptographic operations like signing and verification.
use crate::sha256::Hash;
use crate::utils::Saveable;
use ecdsa::{
    signature::Signer, signature::Verifier, Signature as ECDSASignature, SigningKey, VerifyingKey,
};
use k256::Secp256k1;
use rand;
use serde::{Deserialize, Serialize};
use spki::EncodePublicKey;
use std::io::{Error as IoError, ErrorKind as IoErrorKind, Read, Result as IoResult, Write};

/// Represents an ECDSA signature.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Signature(ECDSASignature<Secp256k1>);
impl Signature {
    /// Signs the output hash with the given private key.
    ///
    /// # Arguments
    ///
    /// * `output_hash` - The hash of the output to sign.
    /// * `private_key` - The private key to use for signing.
    ///
    /// # Returns
    ///
    /// A new `Signature` instance.
    pub fn sign_output(output_hash: &Hash, private_key: &PrivateKey) -> Self {
        let signing_key = &private_key.0;
        let signature = signing_key.sign(&output_hash.as_bytes());
        Signature(signature)
    }

    /// Verifies the signature against the output hash and public key.
    ///
    /// # Arguments
    ///
    /// * `output_hash` - The hash of the output to verify.
    /// * `public_key` - The public key to use for verification.
    ///
    /// # Returns
    ///
    /// `true` if the signature is valid, `false` otherwise.
    pub fn verify(&self, output_hash: &Hash, public_key: &PublicKey) -> bool {
        public_key
            .0
            .verify(&output_hash.as_bytes(), &self.0)
            .is_ok()
    }
}

/// Represents a public key.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey<Secp256k1>);

/// Represents a private key.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PrivateKey(#[serde(with = "signkey_serde")] SigningKey<Secp256k1>);

impl PrivateKey {
    /// Creates a new random private key.
    pub fn new_key() -> Self {
        PrivateKey(SigningKey::random(&mut rand::thread_rng()))
    }

    /// Returns the public key corresponding to this private key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(*self.0.verifying_key())
    }
}

/// Custom serialization and deserialization for `SigningKey`.
mod signkey_serde {
    use serde::Deserialize;

    /// Serializes a `SigningKey` into bytes.
    pub fn serialize<S>(
        key: &super::SigningKey<super::Secp256k1>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&key.to_bytes())
    }

    /// Deserializes a `SigningKey` from bytes.
    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<super::SigningKey<super::Secp256k1>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
        Ok(super::SigningKey::from_slice(&bytes).unwrap())
    }
}

impl Saveable for PrivateKey {
    /// Loads a private key from a reader.
    fn load<I: Read>(reader: I) -> IoResult<Self> {
        ciborium::de::from_reader(reader)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "failed to serialize PrivateKey"))
    }

    /// Saves a private key to a writer.
    fn save<O: Write>(&self, writer: O) -> IoResult<()> {
        ciborium::ser::into_writer(self, writer).map_err(|_| {
            IoError::new(IoErrorKind::InvalidData, "Failed to serialize PrivateKey")
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Hash;

    #[test]
    fn test_key_generation() {
        let private_key = PrivateKey::new_key();
        let public_key = private_key.public_key();
        assert_ne!(private_key.0.to_bytes().as_slice(), public_key.0.to_encoded_point(true).as_bytes());
    }

    #[test]
    fn test_signature_sign_verify() {
        let private_key = PrivateKey::new_key();
        let public_key = private_key.public_key();
        let data = "test data";
        let hash = Hash::new(&data);

        let signature = Signature::sign_output(&hash, &private_key);
        assert!(signature.verify(&hash, &public_key));
    }

    #[test]
    fn test_signature_invalid_key() {
        let private_key1 = PrivateKey::new_key();
        let private_key2 = PrivateKey::new_key();
        let public_key2 = private_key2.public_key();
        let data = "test data";
        let hash = Hash::new(&data);

        let signature = Signature::sign_output(&hash, &private_key1);
        assert!(!signature.verify(&hash, &public_key2));
    }

    #[test]
    fn test_signature_tampered_message() {
        let private_key = PrivateKey::new_key();
        let public_key = private_key.public_key();
        let data1 = "test data 1";
        let data2 = "test data 2";
        let hash1 = Hash::new(&data1);
        let hash2 = Hash::new(&data2);

        let signature = Signature::sign_output(&hash1, &private_key);
        assert!(!signature.verify(&hash2, &public_key));
    }

    #[test]
    fn test_save_load_private_key() {
        let private_key = PrivateKey::new_key();
        let mut buffer = Vec::new();
        private_key.save(&mut buffer).unwrap();
        let loaded_private_key = PrivateKey::load(&buffer[..]).unwrap();
        assert_eq!(private_key.0.to_bytes(), loaded_private_key.0.to_bytes());
    }

    #[test]
    fn test_save_load_public_key() {
        let private_key = PrivateKey::new_key();
        let public_key = private_key.public_key();
        let mut buffer = Vec::new();
        public_key.save(&mut buffer).unwrap();
        let loaded_public_key = PublicKey::load(&buffer[..]).unwrap();
        assert_eq!(public_key, loaded_public_key);
    }
}

impl Saveable for PublicKey {
    /// Loads a public key from a reader.
    fn load<I: Read>(mut reader: I) -> IoResult<Self> {
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;

        let public_key = buf
            .parse()
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to parse PublicKey"))?;
        Ok(PublicKey(public_key))
    }

    /// Saves a public key to a writer.
    fn save<O: Write>(&self, mut writer: O) -> IoResult<()> {
        let s = self
            .0
            .to_public_key_pem(Default::default())
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to serialize PublicKey"))?;
        writer.write_all(s.as_bytes())?;
        Ok(())
    }
}
