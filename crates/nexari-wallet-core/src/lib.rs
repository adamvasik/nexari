#![forbid(unsafe_code)]
//! HD wallet engine (`BIP-39`, `SLIP-10`, `Argon2id` keystore, `BnB` coin selection, `PSBT`, `Plot-NFT`).

pub mod coin_selection;
pub mod error;
pub mod hd;
pub mod keystore;
pub mod plot_nft;
pub mod psbt;

pub use coin_selection::{CoinSelectionResult, WalletUtxo, estimate_fee_nexa, select_coins};
pub use error::WalletError;
pub use hd::{
    ExtendedKey, HARDENED_BIT, NEXARI_COIN_TYPE, change_path, generate_mnemonic_24,
    mnemonic_to_seed, plot_path, receive_path,
};
pub use keystore::{EncryptedKeystore, KdfParams, KeystoreSecret};
pub use plot_nft::{PlotNftRecord, build_pool_switch_psbt, create_plot_nft_record};
pub use psbt::{PSBT_MAGIC, Psbt, PsbtInput};
