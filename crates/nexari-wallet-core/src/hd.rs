//! `BIP-39` 24-word mnemonic generation and `SLIP-10` `Ed25519` hierarchical key derivation.

use crate::error::WalletError;
use hmac::{Hmac, Mac};
use nexari_crypto::{PublicKeyBytes, SecretKey};
use nexari_primitives::{Address, Network};
use nexari_script::p2tr_key_path_commitment;
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Registered Nexari `SLIP-44` coin type (`9332`).
pub const NEXARI_COIN_TYPE: u32 = 9332;

/// Hardened derivation bit flag (`0x8000_0000`).
pub const HARDENED_BIT: u32 = 0x8000_0000;

type HmacSha512 = Hmac<Sha512>;

/// Generates a fresh 24-word English `BIP-39` mnemonic from 256 bits of OS entropy.
pub fn generate_mnemonic_24() -> Result<String, WalletError> {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy)
        .map_err(|e| WalletError::Mnemonic(e.to_string()))?;
    entropy.zeroize();
    Ok(mnemonic.to_string())
}

/// Validates a `BIP-39` phrase and derives the 64-byte `PBKDF2` seed.
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<[u8; 64], WalletError> {
    let mnemonic = phrase
        .trim()
        .parse::<bip39::Mnemonic>()
        .map_err(|e| WalletError::Mnemonic(e.to_string()))?;
    Ok(mnemonic.to_seed(passphrase))
}

/// Returns the hardened `BIP-44` / `SLIP-10` receive path `[44, 9332, account, 0, index]`.
#[must_use]
pub const fn receive_path(account: u32, index: u32) -> [u32; 5] {
    [44, NEXARI_COIN_TYPE, account, 0, index]
}

/// Returns the hardened `BIP-44` / `SLIP-10` change path `[44, 9332, account, 1, index]`.
#[must_use]
pub const fn change_path(account: u32, index: u32) -> [u32; 5] {
    [44, NEXARI_COIN_TYPE, account, 1, index]
}

/// Returns the hardened `Plot-NFT` derivation path `[12381, 9332, account, index]`.
#[must_use]
pub const fn plot_path(account: u32, index: u32) -> [u32; 4] {
    [12381, NEXARI_COIN_TYPE, account, index]
}

/// `SLIP-10` extended `Ed25519` private key with redacted `Debug` output and zeroize-on-drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedKey {
    key: [u8; 32],
    chain_code: [u8; 32],
}

impl fmt::Debug for ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtendedKey([REDACTED])")
    }
}

impl ExtendedKey {
    /// Derives the `SLIP-10` `Ed25519` master key from a seed slice (`HMAC-SHA512("ed25519 seed", seed)`).
    pub fn master_from_seed(seed: &[u8]) -> Result<Self, WalletError> {
        let mut mac = HmacSha512::new_from_slice(b"ed25519 seed")
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        mac.update(seed);
        let out = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        key.copy_from_slice(&out[..32]);
        chain_code.copy_from_slice(&out[32..]);
        Ok(Self { key, chain_code })
    }

    /// Derives a hardened child key at `index` (automatically setting `HARDENED_BIT`).
    pub fn derive_hardened(&self, index: u32) -> Result<Self, WalletError> {
        let hardened_idx = index | HARDENED_BIT;
        let mut mac = HmacSha512::new_from_slice(&self.chain_code)
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        mac.update(&[0x00]);
        mac.update(&self.key);
        mac.update(&hardened_idx.to_be_bytes());
        let out = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        key.copy_from_slice(&out[..32]);
        chain_code.copy_from_slice(&out[32..]);
        Ok(Self { key, chain_code })
    }

    /// Derives a descendant key along a slice of unhardened-numbered path components (all hardened per `SLIP-10`).
    pub fn derive_path(&self, path: &[u32]) -> Result<Self, WalletError> {
        let mut current = self.clone();
        for &component in path {
            current = current.derive_hardened(component)?;
        }
        Ok(current)
    }

    /// Returns the raw 32-byte `Ed25519` private scalar seed.
    #[must_use]
    pub fn key_bytes(&self) -> [u8; 32] {
        self.key
    }

    /// Returns the raw 32-byte `SLIP-10` chain code.
    #[must_use]
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// Converts this extended key into a signing [`SecretKey`].
    #[must_use]
    pub fn to_secret_key(&self) -> SecretKey {
        SecretKey::from_bytes(self.key)
    }

    /// Returns the compressed `Ed25519` public key bytes.
    #[must_use]
    pub fn public_key(&self) -> PublicKeyBytes {
        self.to_secret_key().public_key()
    }

    /// Builds a `Bech32m` Taproot key-path [`Address`] on `network`.
    #[must_use]
    pub fn to_p2tr_address(&self, network: Network) -> Address {
        let pub_key = self.public_key();
        let commitment = p2tr_key_path_commitment(&pub_key, None);
        Address::v1(network, commitment)
    }
}

#[cfg(test)]
mod tests {
    use super::{ExtendedKey, generate_mnemonic_24, mnemonic_to_seed, receive_path};

    #[test]
    fn slip10_ed25519_test_vector_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").expect("hex");
        let master = ExtendedKey::master_from_seed(&seed).expect("master");
        assert_eq!(
            hex::encode(master.key_bytes()),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex::encode(master.chain_code()),
            "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"
        );

        let child_0 = master.derive_hardened(0).expect("m/0'");
        assert_eq!(
            hex::encode(child_0.key_bytes()),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
        assert_eq!(
            hex::encode(child_0.chain_code()),
            "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"
        );
    }

    #[test]
    fn generate_24_word_mnemonic_and_derive_receive_keys() {
        let phrase = generate_mnemonic_24().expect("mnemonic");
        assert_eq!(phrase.split_whitespace().count(), 24);
        let seed = mnemonic_to_seed(&phrase, "nexari-pw").expect("seed");
        let master = ExtendedKey::master_from_seed(&seed).expect("master");
        let k0 = master.derive_path(&receive_path(0, 0)).expect("k0");
        let k1 = master.derive_path(&receive_path(0, 1)).expect("k1");
        assert_ne!(k0.public_key(), k1.public_key());
    }
}
