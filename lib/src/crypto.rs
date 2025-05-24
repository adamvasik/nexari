// Keep old ECDSA imports only once at the top
use ecdsa::{Signature as EcdsaOldSignature, SigningKey as EcdsaOldSigningKey, VerifyingKey as EcdsaOldVerifyingKey};
use k256::Secp256k1;
use spki::EncodePublicKey;

// New EdDSA imports: Only import constants directly. Types will be fully qualified.
use ed25519_dalek::{KEYPAIR_LENGTH, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};

use rand_core::OsRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::convert::TryInto;
use std::io::{Error as IoError, ErrorKind as IoErrorKind, Read, Result as IoResult, Write};

use crate::sha256::Hash;
use crate::utils::Saveable;

// --- EdDSA Implementation ---

mod ed25519_serde {
    use super::*; // Imports constants like SIGNATURE_LENGTH

    // For EdDSAPublicKey (which wraps ed25519_dalek::PublicKey)
    pub mod ed_public_key {
        use super::*;
        pub fn serialize<S>(key: &ed25519_dalek::PublicKey, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_bytes(key.as_bytes())
        }

        pub fn deserialize<'de, D>(deserializer: D) -> Result<ed25519_dalek::PublicKey, D::Error>
        where
            D: Deserializer<'de>,
        {
            let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
            ed25519_dalek::PublicKey::from_bytes(&bytes).map_err(|e| {
                serde::de::Error::custom(format!("ed25519_dalek::PublicKey from_bytes error: {}", e))
            })
        }
    }

    // For EdDSAPrivateKey (which wraps ed25519_dalek::Keypair)
    pub mod ed_keypair {
        use super::*;
        pub fn serialize<S>(keypair: &ed25519_dalek::Keypair, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_bytes(&keypair.to_keypair_bytes())
        }

        pub fn deserialize<'de, D>(deserializer: D) -> Result<ed25519_dalek::Keypair, D::Error>
        where
            D: Deserializer<'de>,
        {
            let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
            ed25519_dalek::Keypair::from_keypair_bytes(&bytes).map_err(|e| {
                serde::de::Error::custom(format!("ed25519_dalek::Keypair from_keypair_bytes error: {}", e))
            })
        }
    }

    // For EdDSASignature (which wraps ed25519_dalek::Signature)
    pub mod ed_signature {
        use super::*;
        pub fn serialize<S>(sig: &ed25519_dalek::Signature, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_bytes(&sig.to_bytes())
        }

        pub fn deserialize<'de, D>(deserializer: D) -> Result<ed25519_dalek::Signature, D::Error>
        where
            D: Deserializer<'de>,
        {
            let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
            let signature_array: [u8; SIGNATURE_LENGTH] =
                bytes.try_into().map_err(|v_bytes: Vec<u8>| {
                    serde::de::Error::custom(format!(
                        "Signature deserialize: invalid length, expected {} got {}",
                        SIGNATURE_LENGTH,
                        v_bytes.len()
                    ))
                })?;
            Ok(ed25519_dalek::Signature::from_bytes(&signature_array))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdDSAPublicKey(#[serde(with = "ed25519_serde::ed_public_key")] pub ed25519_dalek::PublicKey);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdDSAPrivateKey {
    #[serde(with = "ed25519_serde::ed_keypair")]
    pub keypair: ed25519_dalek::Keypair,
}

impl EdDSAPrivateKey {
    pub fn new_key() -> Self {
        let keypair = ed25519_dalek::Keypair::generate(&mut OsRng);
        EdDSAPrivateKey { keypair }
    }

    pub fn public_key(&self) -> EdDSAPublicKey {
        EdDSAPublicKey(self.keypair.public)
    }
}

impl Saveable for EdDSAPrivateKey {
    fn load<I: Read>(mut reader: I) -> IoResult<Self> {
        let mut key_bytes = [0u8; KEYPAIR_LENGTH];
        reader.read_exact(&mut key_bytes)?;
        let keypair = ed25519_dalek::Keypair::from_keypair_bytes(&key_bytes)
            .map_err(|e| IoError::new(IoErrorKind::InvalidData, format!("Failed to parse EdDSA private key: {}", e)))?;
        Ok(EdDSAPrivateKey { keypair })
    }

    fn save<O: Write>(&self, mut writer: O) -> IoResult<()> {
        writer.write_all(&self.keypair.to_keypair_bytes())?;
        Ok(())
    }
}

impl Saveable for EdDSAPublicKey {
    fn load<I: Read>(mut reader: I) -> IoResult<Self> {
        let mut key_bytes = [0u8; PUBLIC_KEY_LENGTH];
        reader.read_exact(&mut key_bytes)?;
        let public_key = ed25519_dalek::PublicKey::from_bytes(&key_bytes)
            .map_err(|e| IoError::new(IoErrorKind::InvalidData, format!("Failed to parse EdDSA public key: {}", e)))?;
        Ok(EdDSAPublicKey(public_key))
    }

    fn save<O: Write>(&self, mut writer: O) -> IoResult<()> {
        writer.write_all(self.0.as_bytes())?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdDSASignature(#[serde(with = "ed25519_serde::ed_signature")] pub ed25519_dalek::Signature);

impl EdDSASignature {
    pub fn sign_output(output_hash: &Hash, private_key: &EdDSAPrivateKey) -> Self {
        let signature = private_key.keypair.sign(output_hash.as_bytes());
        EdDSASignature(signature)
    }

    pub fn verify(&self, output_hash: &Hash, public_key: &EdDSAPublicKey) -> bool {
        public_key.0.verify(output_hash.as_bytes(), &self.0).is_ok()
    }
}

// --- Type Aliases for current main crypto types ---
pub type PublicKey = EdDSAPublicKey;
pub type PrivateKey = EdDSAPrivateKey;
pub type Signature = EdDSASignature;


// --- Old ECDSA structs (renamed) ---
// These are kept for potential future migration paths or if other parts of a larger system still use them.
// For this task, the wallet will migrate to EdDSA via the type aliases above.

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EcdsaSignature(EcdsaOldSignature<Secp256k1>);
// impl EcdsaSignature {
//     pub fn sign_output(output_hash: &Hash, private_key: &EcdsaPrivateKey) -> Self {
//         let signing_key = &private_key.0;
//         let signature = signing_key.sign(&output_hash.as_bytes());
//         EcdsaSignature(signature)
//     }
//     pub fn verify(&self, output_hash: &Hash, public_key: &EcdsaPublicKey) -> bool {
//         public_key.0.verify(&output_hash.as_bytes(), &self.0).is_ok()
//     }
// }

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EcdsaPublicKey(EcdsaOldVerifyingKey<Secp256k1>);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EcdsaPrivateKey(#[serde(with = "ecdsa_signkey_serde")] EcdsaOldSigningKey<Secp256k1>);

// impl EcdsaPrivateKey {
//     pub fn new_key() -> Self {
//         EcdsaPrivateKey(EcdsaOldSigningKey::random(&mut rand::thread_rng()))
//     }

//     pub fn public_key(&self) -> EcdsaPublicKey {
//         EcdsaPublicKey(self.0.verifying_key().clone())
//     }
// }

mod ecdsa_signkey_serde {
    use super::*;
    use serde::Deserialize;

    /// Serializes a `SigningKey` into bytes.
    pub fn serialize<S>(
        key: &EcdsaOldSigningKey<Secp256k1>,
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
    ) -> Result<EcdsaOldSigningKey<Secp256k1>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
        EcdsaOldSigningKey::from_slice(&bytes).map_err(serde::de::Error::custom)
    }
}

impl Saveable for EcdsaPrivateKey {
    fn load<I: Read>(reader: I) -> IoResult<Self> {
        // This used ciborium before, which is a binary format.
        // For simplicity, if we need to keep this, we should stick to a similar robust approach.
        // The previous implementation was:
        ciborium::de::from_reader(reader).map_err(|e| {
            IoError::new(IoErrorKind::InvalidData, format!("failed to deserialize EcdsaPrivateKey: {}", e))
        })
    }

    /// Saves a private key to a writer.
    fn save<O: Write>(&self, writer: O) -> IoResult<()> {
        ciborium::ser::into_writer(self, writer).map_err(|e| {
            IoError::new(
                IoErrorKind::InvalidData, format!("Failed to serialize EcdsaPrivateKey: {}", e)
            )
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

impl Saveable for EcdsaPublicKey {
    fn load<I: Read>(mut reader: I) -> IoResult<Self> {
        // This previously used PEM format for public keys.
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;

        let public_key = buf.parse().map_err(|e| {
            IoError::new(
                IoErrorKind::InvalidData, format!("Failed to parse EcdsaPublicKey from PEM: {}", e)
            )
        })?;
        Ok(EcdsaPublicKey(public_key))
    }

    /// Saves a public key to a writer.
    fn save<O: Write>(&self, mut writer: O) -> IoResult<()> {
        let s = self.0.to_public_key_pem(Default::default()).map_err(|e| {
            IoError::new(IoErrorKind::InvalidData, format!("Failed to serialize EcdsaPublicKey to PEM: {}", e))
        })?;
        writer.write_all(s.as_bytes())?;
        Ok(())
    }
}

// Placeholder function for transaction input if needed, similar to what was in Core.
// It should now use the EdDSA signature.
impl Signature {
     pub fn placeholder() -> Self {
        EdDSASignature::placeholder()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // use crate::sha256::compute_hash_from_bytes; // Will use Hash::hash instead
    use tempfile::NamedTempFile;

    fn sample_hash() -> Hash {
        // Using the existing Hash::hash method which takes a Serialize type
        Hash::hash(&"test message".to_string())
    }

    #[test]
    fn eddsa_key_generation() {
        let private_key = EdDSAPrivateKey::new_key();
        let public_key = private_key.public_key();

        // Check if the public key derived from the private key's keypair matches
        assert_eq!(public_key.0, private_key.keypair.public);
    }

    #[test]
    fn eddsa_sign_and_verify_correct() {
        let private_key = EdDSAPrivateKey::new_key();
        let public_key = private_key.public_key();
        let hash = sample_hash();

        let signature = EdDSASignature::sign_output(&hash, &private_key);
        assert!(signature.verify(&hash, &public_key));
    }

    #[test]
    fn eddsa_verify_fails_different_hash() {
        let private_key = EdDSAPrivateKey::new_key();
        let public_key = private_key.public_key();
        let hash1 = sample_hash();
        let hash2 = Hash::hash(&"different message".to_string());

        let signature = EdDSASignature::sign_output(&hash1, &private_key);
        assert!(!signature.verify(&hash2, &public_key));
    }

    #[test]
    fn eddsa_verify_fails_different_public_key() {
        let private_key1 = EdDSAPrivateKey::new_key();
        // let public_key1 = private_key1.public_key(); // Not used directly for verification

        let private_key2 = EdDSAPrivateKey::new_key();
        let public_key2 = private_key2.public_key(); // Verifier's public key

        let hash = sample_hash();

        // Sign with private_key1
        let signature = EdDSASignature::sign_output(&hash, &private_key1);
        // Verify with public_key2
        assert!(!signature.verify(&hash, &public_key2));
    }
    
    #[test]
    fn eddsa_verify_fails_tampered_signature() {
        let private_key = EdDSAPrivateKey::new_key();
        let public_key = private_key.public_key();
        let hash = sample_hash();

        let mut signature_bytes_array = EdDSASignature::sign_output(&hash, &private_key).0.to_bytes();
        // Tamper the signature (e.g., flip a bit)
        signature_bytes_array[0] = signature_bytes_array[0].wrapping_add(1);
        
        let tampered_signature = EdDSASignature(EdDalekSignature::from_bytes(&signature_bytes_array));
        
        assert!(!tampered_signature.verify(&hash, &public_key));
    }


    #[test]
    fn eddsa_private_key_save_load() {
        let private_key_orig = EdDSAPrivateKey::new_key();
        
        let temp_file = NamedTempFile::new().unwrap();
        private_key_orig.save_to_file(temp_file.path().to_str().unwrap()).unwrap();
        
        let private_key_loaded = EdDSAPrivateKey::load_from_file(temp_file.path().to_str().unwrap()).unwrap();
        
        // Compare the byte representation of the keypairs
        assert_eq!(private_key_orig.keypair.to_keypair_bytes(), private_key_loaded.keypair.to_keypair_bytes());

        // Also check if public keys match
        assert_eq!(private_key_orig.public_key(), private_key_loaded.public_key());
    }

    #[test]
    fn eddsa_public_key_save_load() {
        let private_key = EdDSAPrivateKey::new_key();
        let public_key_orig = private_key.public_key();

        let temp_file = NamedTempFile::new().unwrap();
        public_key_orig.save_to_file(temp_file.path().to_str().unwrap()).unwrap();

        let public_key_loaded = EdDSAPublicKey::load_from_file(temp_file.path().to_str().unwrap()).unwrap();

        assert_eq!(public_key_orig, public_key_loaded);
    }
    
    #[test]
    fn eddsa_loaded_keys_can_sign_verify() {
        // 1. Create original keys and save them
        let private_key_orig = EdDSAPrivateKey::new_key();
        let public_key_orig = private_key_orig.public_key();
        
        let priv_file = NamedTempFile::new().unwrap();
        let pub_file = NamedTempFile::new().unwrap();

        private_key_orig.save_to_file(priv_file.path().to_str().unwrap()).unwrap();
        public_key_orig.save_to_file(pub_file.path().to_str().unwrap()).unwrap();

        // 2. Load the keys back
        let private_key_loaded = EdDSAPrivateKey::load_from_file(priv_file.path().to_str().unwrap()).unwrap();
        let public_key_loaded = EdDSAPublicKey::load_from_file(pub_file.path().to_str().unwrap()).unwrap();
        
        // 3. Check if loaded keys can sign and verify
        let hash = sample_hash();
        let signature = EdDSASignature::sign_output(&hash, &private_key_loaded);
        assert!(signature.verify(&hash, &public_key_loaded));
        
        // Optional: Cross-verify with original public key if desired
        assert!(signature.verify(&hash, &public_key_orig));
    }

    #[test]
    fn eddsa_signature_serde() {
        let private_key = EdDSAPrivateKey::new_key();
        let hash = sample_hash();
        let signature_orig = EdDSASignature::sign_output(&hash, &private_key);

        let mut serialized_sig_vec = Vec::new();
        ciborium::ser::into_writer(&signature_orig, &mut serialized_sig_vec).expect("Serialization failed");
        let deserialized_sig: EdDSASignature = ciborium::de::from_reader(&serialized_sig_vec[..]).expect("Deserialization failed");
        
        assert_eq!(signature_orig, deserialized_sig);
    }
    
    #[test]
    fn eddsa_public_key_serde() {
        let private_key = EdDSAPrivateKey::new_key();
        let pub_key_orig = private_key.public_key();

        let mut serialized_pub_vec = Vec::new();
        ciborium::ser::into_writer(&pub_key_orig, &mut serialized_pub_vec).expect("Serialization failed");
        let deserialized_pub: EdDSAPublicKey = ciborium::de::from_reader(&serialized_pub_vec[..]).expect("Deserialization failed");
        
        assert_eq!(pub_key_orig, deserialized_pub);
    }

    #[test]
    fn eddsa_private_key_serde() {
        // Note: EdDSAPrivateKey contains ed25519_dalek::Keypair.
        // The custom serde for keypair serializes it to bytes.
        let priv_key_orig = EdDSAPrivateKey::new_key();

        let mut serialized_priv_vec = Vec::new();
        ciborium::ser::into_writer(&priv_key_orig, &mut serialized_priv_vec).expect("Serialization failed");
        let deserialized_priv: EdDSAPrivateKey = ciborium::de::from_reader(&serialized_priv_vec[..]).expect("Deserialization failed");
        
        // Compare the byte representation of the keypairs
        assert_eq!(priv_key_orig.keypair.to_keypair_bytes(), deserialized_priv.keypair.to_keypair_bytes());
        assert_eq!(priv_key_orig.public_key(), deserialized_priv.public_key());
    }
    
    #[test]
    fn signature_placeholder_is_valid_struct() {
        let placeholder = Signature::placeholder();
        // Ensure it's a valid EdDSASignature struct, even if the inner signature is fixed
        assert_eq!(placeholder.0.to_bytes().len(), SIGNATURE_LENGTH);
    }
}