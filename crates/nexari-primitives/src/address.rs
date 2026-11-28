//! `Bech32m` v1 address encoding and decoding for Nexari v2 (NIP-003).

use crate::hash::Hash256;
use crate::network::Network;
use bech32::{Hrp, segwit};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Witness program version for Taproot/MAST (`v1`) addresses.
pub const ADDRESS_VERSION_V1: u8 = 1;

/// Errors returned when encoding or decoding a [`Address`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AddressError {
    /// Underlying `Bech32m` encoding/decoding error.
    #[error("bech32m error: {0}")]
    Bech32(String),
    /// Human-readable prefix does not match any supported Nexari network.
    #[error("unknown address HRP '{0}'")]
    UnknownHrp(String),
    /// `SegWit` witness version is unsupported.
    #[error("unsupported address version {0} (expected 1)")]
    UnsupportedVersion(u8),
    /// Program byte length was not 32 bytes.
    #[error("invalid commitment length {0} bytes (expected 32)")]
    InvalidProgramLength(usize),
}

/// A `Bech32m` address encoding a network and 32-byte script/Taproot commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    /// Target network (`nex`, `tnex`, `dnex`, `rnex`).
    pub network: Network,
    /// Witness version (`1`).
    pub version: u8,
    /// 32-byte Taproot/MAST script commitment.
    pub commitment: Hash256,
}

impl Address {
    /// Constructs a `v1` `Bech32m` address for `network` and `commitment`.
    pub const fn v1(network: Network, commitment: Hash256) -> Self {
        Self {
            network,
            version: ADDRESS_VERSION_V1,
            commitment,
        }
    }

    /// Encodes this address as a lowercase `Bech32m` string (`nex1p...`).
    pub fn encode(&self) -> Result<String, AddressError> {
        if self.version != ADDRESS_VERSION_V1 {
            return Err(AddressError::UnsupportedVersion(self.version));
        }
        let hrp = Hrp::parse(self.network.params().bech32_hrp)
            .map_err(|e| AddressError::Bech32(e.to_string()))?;
        segwit::encode(hrp, segwit::VERSION_1, self.commitment.as_bytes())
            .map_err(|e| AddressError::Bech32(e.to_string()))
    }

    /// Decodes a `Bech32m` string into an [`Address`].
    pub fn decode(s: &str) -> Result<Self, AddressError> {
        let (hrp, version, program) =
            segwit::decode(s.trim()).map_err(|e| AddressError::Bech32(e.to_string()))?;

        let network = match hrp.as_str().to_ascii_lowercase().as_str() {
            "nex" => Network::Mainnet,
            "tnex" => Network::Testnet,
            "dnex" => Network::Devnet,
            "rnex" => Network::Regtest,
            other => return Err(AddressError::UnknownHrp(other.to_owned())),
        };

        let version_u8 = version.to_u8();
        if version_u8 != ADDRESS_VERSION_V1 {
            return Err(AddressError::UnsupportedVersion(version_u8));
        }
        if program.len() != 32 {
            return Err(AddressError::InvalidProgramLength(program.len()));
        }

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&program);
        Ok(Self::v1(network, Hash256::from_bytes(bytes)))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.encode() {
            Ok(encoded) => f.write_str(&encoded),
            Err(_) => Err(fmt::Error),
        }
    }
}

impl FromStr for Address {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HashDomain;
    use proptest::prelude::*;

    #[test]
    fn address_encode_decode_all_networks() {
        let commitment = Hash256::domain_hash(HashDomain::TxId, b"addr-test");
        for (network, prefix) in [
            (Network::Mainnet, "nex1p"),
            (Network::Testnet, "tnex1p"),
            (Network::Devnet, "dnex1p"),
            (Network::Regtest, "rnex1p"),
        ] {
            let addr = Address::v1(network, commitment);
            let encoded = addr.encode().unwrap();
            assert!(encoded.starts_with(prefix), "unexpected prefix: {encoded}");
            let decoded: Address = encoded.parse().unwrap();
            assert_eq!(decoded, addr);
        }
    }

    #[test]
    fn address_rejects_unknown_hrp_and_tampered_checksum() {
        let addr = Address::v1(Network::Mainnet, Hash256::ZERO);
        let mut encoded = addr.encode().unwrap();
        let last = encoded.pop().unwrap();
        let flipped = if last == 'q' { 'p' } else { 'q' };
        encoded.push(flipped);
        assert!(matches!(
            Address::decode(&encoded),
            Err(AddressError::Bech32(_))
        ));

        let hrp = Hrp::parse("bc").unwrap();
        let btc_addr = segwit::encode(hrp, segwit::VERSION_1, &[0u8; 32]).unwrap();
        assert_eq!(
            Address::decode(&btc_addr),
            Err(AddressError::UnknownHrp("bc".to_owned()))
        );
    }

    proptest! {
        #[test]
        fn prop_address_roundtrip(bytes in any::<[u8; 32]>()) {
            let addr = Address::v1(Network::Mainnet, Hash256::from_bytes(bytes));
            let s = addr.encode().unwrap();
            let decoded = Address::decode(&s).unwrap();
            prop_assert_eq!(decoded, addr);
        }
    }
}
