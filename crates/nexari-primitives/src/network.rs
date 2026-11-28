//! Network definitions and consensus parameter presets (NIP-002, NIP-003, NIP-005).

use crate::amount::NEXA_PER_NEX;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Supported Nexari network environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Production Nexari network.
    Mainnet,
    /// Public incentivized/staging test network.
    Testnet,
    /// Shared developer integration network.
    Devnet,
    /// Local instant-mining regression test network.
    Regtest,
}

/// Errors when parsing a [`Network`] from a string.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown network '{0}' (expected: mainnet, testnet, devnet, regtest)")]
pub struct NetworkParseError(pub String);

impl FromStr for Network {
    type Err = NetworkParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "main" => Ok(Self::Mainnet),
            "testnet" | "test" => Ok(Self::Testnet),
            "devnet" | "dev" => Ok(Self::Devnet),
            "regtest" | "reg" => Ok(Self::Regtest),
            other => Err(NetworkParseError(other.to_owned())),
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mainnet => f.write_str("mainnet"),
            Self::Testnet => f.write_str("testnet"),
            Self::Devnet => f.write_str("devnet"),
            Self::Regtest => f.write_str("regtest"),
        }
    }
}

/// Consensus, networking, and emission constants for a given [`Network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkParams {
    /// Active network variant.
    pub network: Network,
    /// Bech32m human-readable address prefix (`nex`, `tnex`, `dnex`, `rnex`).
    pub bech32_hrp: &'static str,
    /// 4-byte P2P network magic bytes.
    pub p2p_magic: [u8; 4],
    /// Default P2P listen port.
    pub default_p2p_port: u16,
    /// Default JSON-RPC listen port.
    pub default_rpc_port: u16,
    /// Target inter-block interval in seconds.
    pub target_block_time_secs: u64,
    /// Initial block reward in `nexa` (`25 NEX = 2_500_000_000 nexa`).
    pub initial_subsidy_nexa: u64,
    /// Blocks between reward halvings.
    pub halving_interval: u64,
    /// Perpetual tail emission floor in `nexa` (`1 NEX = 100_000_000 nexa`).
    pub tail_emission_nexa: u64,
    /// Sequential Wesolowski VDF iterations per block.
    pub vdf_iterations_per_block: u64,
    /// Minimum plot size in nonces (`256 KiB` each).
    pub min_plot_nonces: u64,
}

impl Network {
    /// Returns the canonical [`NetworkParams`] for this network.
    pub const fn params(self) -> NetworkParams {
        match self {
            Self::Mainnet => NetworkParams {
                network: Self::Mainnet,
                bech32_hrp: "nex",
                p2p_magic: *b"NXR1",
                default_p2p_port: 19333,
                default_rpc_port: 19332,
                target_block_time_secs: 20,
                initial_subsidy_nexa: 25 * NEXA_PER_NEX,
                halving_interval: 3_153_600,
                tail_emission_nexa: NEXA_PER_NEX,
                vdf_iterations_per_block: 1_000_000,
                min_plot_nonces: 4_096,
            },
            Self::Testnet => NetworkParams {
                network: Self::Testnet,
                bech32_hrp: "tnex",
                p2p_magic: *b"NXT1",
                default_p2p_port: 29333,
                default_rpc_port: 29332,
                target_block_time_secs: 20,
                initial_subsidy_nexa: 25 * NEXA_PER_NEX,
                halving_interval: 3_153_600,
                tail_emission_nexa: NEXA_PER_NEX,
                vdf_iterations_per_block: 500_000,
                min_plot_nonces: 256,
            },
            Self::Devnet => NetworkParams {
                network: Self::Devnet,
                bech32_hrp: "dnex",
                p2p_magic: *b"NXD1",
                default_p2p_port: 39333,
                default_rpc_port: 39332,
                target_block_time_secs: 10,
                initial_subsidy_nexa: 25 * NEXA_PER_NEX,
                halving_interval: 100_000,
                tail_emission_nexa: NEXA_PER_NEX,
                vdf_iterations_per_block: 10_000,
                min_plot_nonces: 16,
            },
            Self::Regtest => NetworkParams {
                network: Self::Regtest,
                bech32_hrp: "rnex",
                p2p_magic: *b"NXRT",
                default_p2p_port: 49333,
                default_rpc_port: 49332,
                target_block_time_secs: 5,
                initial_subsidy_nexa: 25 * NEXA_PER_NEX,
                halving_interval: 150,
                tail_emission_nexa: NEXA_PER_NEX,
                vdf_iterations_per_block: 100,
                min_plot_nonces: 4,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_params_match_spec() {
        let main = Network::Mainnet.params();
        assert_eq!(main.bech32_hrp, "nex");
        assert_eq!(main.target_block_time_secs, 20);
        assert_eq!(main.initial_subsidy_nexa, 2_500_000_000);
        assert_eq!(main.halving_interval, 3_153_600);
        assert_eq!(main.tail_emission_nexa, 100_000_000);

        assert_eq!("Testnet".parse::<Network>().unwrap(), Network::Testnet);
        assert_eq!(Network::Regtest.params().bech32_hrp, "rnex");
    }
}
