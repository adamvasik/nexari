//! `Argon2id` + `ChaCha20-Poly1305` encrypted wallet keystore with atomic disk persistence.

use crate::error::WalletError;
use crate::plot_nft::PlotNftRecord;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use nexari_primitives::Network;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEYSTORE_VERSION: u32 = 1;
const KEYSTORE_AAD: &[u8] = b"nexari-keystore-v1";

/// `Argon2id` work-factor parameters embedded into each keystore file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in kibibytes.
    pub mem_cost_kib: u32,
    /// Number of iterations.
    pub time_cost: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
}

impl KdfParams {
    /// Production `Argon2id` parameters (`64 MiB`, `3` passes, `1` lane).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            mem_cost_kib: 65_536,
            time_cost: 3,
            parallelism: 1,
        }
    }

    /// Lightweight `Argon2id` parameters for automated tests (`4 MiB`, `1` pass).
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            mem_cost_kib: 4_096,
            time_cost: 1,
            parallelism: 1,
        }
    }
}

/// Decrypted mnemonic secret payload stored inside [`EncryptedKeystore`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeystoreSecret {
    /// Space-separated 24-word `BIP-39` mnemonic phrase.
    pub mnemonic: String,
    /// Optional `BIP-39` extension passphrase.
    pub bip39_passphrase: String,
}

impl fmt::Debug for KeystoreSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeystoreSecret([REDACTED])")
    }
}

/// Encrypted HD wallet container saved atomically on disk as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    /// Container schema version (`1`).
    pub version: u32,
    /// Active network preset.
    pub network: Network,
    /// Next unused `BIP-44` receive address index.
    pub next_receive_index: u32,
    /// Next unused `BIP-44` change address index.
    pub next_change_index: u32,
    /// Registered `Plot-NFT` pooling identities derived from this seed.
    pub plot_nfts: Vec<PlotNftRecord>,
    /// `Argon2id` work factor parameters.
    pub kdf: KdfParams,
    /// Hex-encoded 16-byte random salt.
    pub salt_hex: String,
    /// Hex-encoded 12-byte random `ChaCha20-Poly1305` nonce.
    pub nonce_hex: String,
    /// Hex-encoded AEAD ciphertext of [`KeystoreSecret`].
    pub ciphertext_hex: String,
}

fn derive_aead_key(
    passphrase: &str,
    salt: &[u8; 16],
    kdf: KdfParams,
) -> Result<[u8; 32], WalletError> {
    let params = Params::new(kdf.mem_cost_kib, kdf.time_cost, kdf.parallelism, Some(32))
        .map_err(|e| WalletError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| WalletError::Kdf(e.to_string()))?;
    Ok(key)
}

impl EncryptedKeystore {
    /// Encrypts `secret` using `encryption_passphrase` and `kdf` into a new keystore.
    pub fn create(
        network: Network,
        secret: &KeystoreSecret,
        encryption_passphrase: &str,
        kdf: KdfParams,
    ) -> Result<Self, WalletError> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let mut key = derive_aead_key(encryption_passphrase, &salt, kdf)?;
        let mut plaintext = serde_json::to_vec(secret)?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        let encrypt_res = cipher.encrypt(
            (&nonce).into(),
            Payload {
                msg: &plaintext,
                aad: KEYSTORE_AAD,
            },
        );
        key.zeroize();
        plaintext.zeroize();
        let ciphertext = encrypt_res.map_err(|_| WalletError::DecryptionFailed)?;

        Ok(Self {
            version: KEYSTORE_VERSION,
            network,
            next_receive_index: 0,
            next_change_index: 0,
            plot_nfts: Vec::new(),
            kdf,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    /// Decrypts the mnemonic secret using `encryption_passphrase`.
    pub fn unlock(&self, encryption_passphrase: &str) -> Result<KeystoreSecret, WalletError> {
        let salt_vec =
            hex::decode(self.salt_hex.trim()).map_err(|_| WalletError::DecryptionFailed)?;
        let salt: [u8; 16] = salt_vec
            .try_into()
            .map_err(|_| WalletError::DecryptionFailed)?;
        let nonce_vec =
            hex::decode(self.nonce_hex.trim()).map_err(|_| WalletError::DecryptionFailed)?;
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| WalletError::DecryptionFailed)?;
        let ciphertext =
            hex::decode(self.ciphertext_hex.trim()).map_err(|_| WalletError::DecryptionFailed)?;

        let mut key = derive_aead_key(encryption_passphrase, &salt, self.kdf)?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        let decrypt_res = cipher.decrypt(
            (&nonce).into(),
            Payload {
                msg: &ciphertext,
                aad: KEYSTORE_AAD,
            },
        );
        key.zeroize();
        let mut plaintext = decrypt_res.map_err(|_| WalletError::DecryptionFailed)?;

        let secret_res = serde_json::from_slice::<KeystoreSecret>(&plaintext);
        plaintext.zeroize();
        let secret = secret_res.map_err(|_| WalletError::DecryptionFailed)?;
        Ok(secret)
    }

    /// Atomically writes the encrypted keystore JSON to `path`.
    pub fn save_to_file(&self, path: &Path) -> Result<(), WalletError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, json)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Loads an encrypted keystore JSON file from `path`.
    pub fn load_from_file(path: &Path) -> Result<Self, WalletError> {
        let bytes = fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{EncryptedKeystore, KdfParams, KeystoreSecret};
    use crate::hd::generate_mnemonic_24;
    use nexari_primitives::Network;
    use tempfile::tempdir;

    #[test]
    fn keystore_roundtrip_and_wrong_passphrase_rejected() {
        let phrase = generate_mnemonic_24().expect("mnemonic");
        let secret = KeystoreSecret {
            mnemonic: phrase.clone(),
            bip39_passphrase: String::new(),
        };
        let ks = EncryptedKeystore::create(
            Network::Regtest,
            &secret,
            "correct-horse-battery",
            KdfParams::fast_for_tests(),
        )
        .expect("encrypt keystore");

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("wallet.nex");
        ks.save_to_file(&path).expect("save keystore");

        let loaded = EncryptedKeystore::load_from_file(&path).expect("load keystore");
        let unlocked = loaded
            .unlock("correct-horse-battery")
            .expect("unlock with valid passphrase");
        assert_eq!(unlocked.mnemonic, phrase);

        assert!(loaded.unlock("wrong-passphrase").is_err());
    }
}
