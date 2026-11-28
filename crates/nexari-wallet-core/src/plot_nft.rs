//! Non-custodial `Plot-NFT` singleton registration and pool-redirect helpers (NIP-002 / NIP-004).

use crate::error::WalletError;
use crate::hd::{ExtendedKey, plot_path};
use crate::psbt::{Psbt, PsbtInput};
use nexari_crypto::{TapLeaf, TapTree, compute_output_commitment};
use nexari_poc::PlotId;
use nexari_primitives::{
    AssetAmount, AssetId, Hash256, HashDomain, OutPoint, Transaction, TxIn, TxOut,
};
use nexari_script::{SighashType, plot_pool_nft_script};
use serde::{Deserialize, Serialize};

/// Persisted `Plot-NFT` pooling configuration owned by the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlotNftRecord {
    /// Human-readable label for this plot identity.
    pub label: String,
    /// Derivation index under `m/12381'/9332'/0'/<index>'`.
    pub plot_index: u32,
    /// Hex-encoded deterministic `PlotId` (`PlotId::derive(plot_pubkey, contract_commitment)`).
    pub plot_id_hex: String,
    /// Hex-encoded 32-byte `Ed25519` plot public key.
    pub plot_pubkey_hex: String,
    /// Hex-encoded 32-byte singleton `AssetId`.
    pub asset_id_hex: String,
    /// Hex-encoded 32-byte Taproot covenant commitment (`script_commitment`).
    pub script_commitment_hex: String,
    /// Optional hex-encoded pool payout script commitment bound via `datum_hash`.
    pub pool_payout_hex: Option<String>,
}

/// Derives a new `Plot-NFT` pooling identity from `seed` at `m/12381'/9332'/0'/<plot_index>'`.
pub fn create_plot_nft_record(
    seed: &[u8],
    plot_index: u32,
    label: String,
    pool_payout: Option<Hash256>,
) -> Result<PlotNftRecord, WalletError> {
    let plot_key = ExtendedKey::master_from_seed(seed)?.derive_path(&plot_path(0, plot_index))?;
    let pub_key = plot_key.public_key();
    let asset_id = AssetId(Hash256::domain_hash(
        HashDomain::PlotId,
        format!("nexari-plot-nft:{plot_index}:{}", hex::encode(pub_key.0)).as_bytes(),
    ));
    let covenant = plot_pool_nft_script(&pub_key, &asset_id);
    let (tree_root, _) = TapTree::build(vec![TapLeaf::v1(covenant.0)]).ok_or_else(|| {
        WalletError::Derivation("failed to construct Plot-NFT MAST tree".to_owned())
    })?;
    let script_commitment = compute_output_commitment(&pub_key, Some(tree_root));
    let plot_id = PlotId::derive(&pub_key.0, &script_commitment);

    Ok(PlotNftRecord {
        label,
        plot_index,
        plot_id_hex: hex::encode(plot_id.0.0),
        plot_pubkey_hex: hex::encode(pub_key.0),
        asset_id_hex: hex::encode(asset_id.0.0),
        script_commitment_hex: hex::encode(script_commitment.0),
        pool_payout_hex: pool_payout.map(|h| hex::encode(h.0)),
    })
}

/// Constructs an unsigned [`Psbt`] preserving the singleton `Plot-NFT` UTXO while updating `pool_datum`.
pub fn build_pool_switch_psbt(
    record: &PlotNftRecord,
    current_utxo: OutPoint,
    current_output: TxOut,
    new_pool_datum: Option<Hash256>,
    fee_nexa: u64,
) -> Result<Psbt, WalletError> {
    let remainder = current_output
        .value
        .checked_sub(nexari_primitives::Amount::from_nexa(fee_nexa))
        .map_err(|_| WalletError::InsufficientFunds {
            available: current_output.value.as_nexa(),
            required: fee_nexa,
        })?;
    let asset_id = record
        .asset_id_hex
        .parse::<Hash256>()
        .map(AssetId)
        .map_err(|e| WalletError::Derivation(e.to_string()))?;
    let script_commitment = record
        .script_commitment_hex
        .parse::<Hash256>()
        .map_err(|e| WalletError::Derivation(e.to_string()))?;

    let tx = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: current_utxo,
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: remainder,
            script_commitment,
            assets: vec![AssetAmount {
                asset_id,
                amount: 1,
            }],
            datum_hash: new_pool_datum,
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };

    Psbt::new(
        tx,
        vec![PsbtInput {
            spent_output: current_output,
            derivation_path: Some(plot_path(0, record.plot_index).to_vec()),
            sighash_type: SighashType::All,
            partial_witness: None,
        }],
    )
}
