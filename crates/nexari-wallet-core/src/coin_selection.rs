//! Branch-and-Bound (`BnB`) exact coin selection with greedy-with-change fallback.

use crate::error::WalletError;
use nexari_primitives::{OutPoint, TxOut};
use serde::{Deserialize, Serialize};

const BASE_TX_BYTES: u64 = 16;
const INPUT_WEIGHT_BYTES: u64 = 180;
const OUTPUT_WEIGHT_BYTES: u64 = 72;
const DUST_THRESHOLD_NEXA: u64 = 1_000;
const MAX_BNB_ITERATIONS: usize = 100_000;

/// Spendable UTXO descriptor tracked by the wallet for coin selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletUtxo {
    /// Outpoint identifier.
    pub outpoint: OutPoint,
    /// Output value and locking commitment.
    pub output: TxOut,
    /// Confirmation height (`0` for mempool/genesis, etc.).
    pub height: u64,
    /// Whether this UTXO is a block reward coinbase output.
    pub is_coinbase: bool,
    /// Hardened `SLIP-10` derivation path owning this output.
    pub derivation_path: Vec<u32>,
}

/// Output of [`select_coins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinSelectionResult {
    /// Chosen UTXOs to spend.
    pub selected: Vec<WalletUtxo>,
    /// Total input value sum in `nexa`.
    pub total_input_nexa: u64,
    /// Estimated miner fee in `nexa`.
    pub fee_nexa: u64,
    /// Change amount returned to wallet in `nexa` (`0` when changeless `BnB` succeeds or dust is absorbed).
    pub change_nexa: u64,
}

/// Estimates transaction byte fee for `num_inputs` and `num_outputs`.
#[must_use]
pub fn estimate_fee_nexa(num_inputs: usize, num_outputs: usize, fee_rate_per_kb: u64) -> u64 {
    if fee_rate_per_kb == 0 {
        return 0;
    }
    let inputs_u64 = u64::try_from(num_inputs).unwrap_or(u64::MAX);
    let outputs_u64 = u64::try_from(num_outputs).unwrap_or(u64::MAX);
    let bytes = BASE_TX_BYTES
        .saturating_add(inputs_u64.saturating_mul(INPUT_WEIGHT_BYTES))
        .saturating_add(outputs_u64.saturating_mul(OUTPUT_WEIGHT_BYTES));
    bytes.saturating_mul(fee_rate_per_kb).div_ceil(1_000).max(1)
}

struct BnbState<'a> {
    eff_values: &'a [u64],
    suffix_sums: &'a [u64],
    target_nexa: u64,
    base_out_fee: u64,
    per_input_fee: u64,
    iterations: usize,
    current: Vec<usize>,
    best_indices: Option<Vec<usize>>,
    best_waste: u64,
}

fn bnb_dfs(idx: usize, curr_sum: u64, st: &mut BnbState<'_>) {
    if st.iterations >= MAX_BNB_ITERATIONS {
        return;
    }
    st.iterations += 1;

    let req = st
        .target_nexa
        .saturating_add(st.base_out_fee)
        .saturating_add(st.per_input_fee.saturating_mul(st.current.len() as u64));

    if curr_sum >= req && !st.current.is_empty() {
        let excess = curr_sum - req;
        if excess <= DUST_THRESHOLD_NEXA && excess < st.best_waste {
            st.best_waste = excess;
            st.best_indices = Some(st.current.clone());
        }
        return;
    }
    if idx >= st.eff_values.len() || curr_sum.saturating_add(st.suffix_sums[idx]) < req {
        return;
    }

    st.current.push(idx);
    bnb_dfs(idx + 1, curr_sum.saturating_add(st.eff_values[idx]), st);
    st.current.pop();

    bnb_dfs(idx + 1, curr_sum, st);
}

fn try_branch_and_bound(
    candidates: &[WalletUtxo],
    target_nexa: u64,
    fee_rate_per_kb: u64,
) -> Option<CoinSelectionResult> {
    if candidates.is_empty() {
        return None;
    }

    let eff_values: Vec<u64> = candidates
        .iter()
        .map(|u| u.output.value.as_nexa())
        .collect();
    let mut suffix_sums = vec![0u64; eff_values.len() + 1];
    for idx in (0..eff_values.len()).rev() {
        suffix_sums[idx] = suffix_sums[idx + 1].saturating_add(eff_values[idx]);
    }

    let base_out_fee = estimate_fee_nexa(0, 1, fee_rate_per_kb);
    let per_input_fee = (INPUT_WEIGHT_BYTES.saturating_mul(fee_rate_per_kb)).div_ceil(1_000);

    let mut st = BnbState {
        eff_values: &eff_values,
        suffix_sums: &suffix_sums,
        target_nexa,
        base_out_fee,
        per_input_fee,
        iterations: 0,
        current: Vec::new(),
        best_indices: None,
        best_waste: u64::MAX,
    };
    bnb_dfs(0, 0, &mut st);

    st.best_indices.map(|indices| {
        let selected: Vec<WalletUtxo> = indices.iter().map(|&i| candidates[i].clone()).collect();
        let total_input_nexa: u64 = selected.iter().map(|u| u.output.value.as_nexa()).sum();
        let fee_nexa = total_input_nexa.saturating_sub(target_nexa);
        CoinSelectionResult {
            selected,
            total_input_nexa,
            fee_nexa,
            change_nexa: 0,
        }
    })
}

/// Selects mature UTXOs covering `target_nexa` plus estimated fee, preferring changeless `BnB`.
pub fn select_coins(
    utxos: &[WalletUtxo],
    target_nexa: u64,
    fee_rate_per_kb: u64,
    current_height: u64,
    coinbase_maturity: u64,
) -> Result<CoinSelectionResult, WalletError> {
    let mut mature: Vec<WalletUtxo> = utxos
        .iter()
        .filter(|u| {
            u.output.assets.is_empty()
                && (!u.is_coinbase || current_height.saturating_sub(u.height) >= coinbase_maturity)
        })
        .cloned()
        .collect();

    mature.sort_by(|a, b| {
        b.output
            .value
            .as_nexa()
            .cmp(&a.output.value.as_nexa())
            .then_with(|| a.outpoint.txid.0.cmp(&b.outpoint.txid.0))
            .then_with(|| a.outpoint.vout.cmp(&b.outpoint.vout))
    });

    if let Some(bnb) = try_branch_and_bound(&mature, target_nexa, fee_rate_per_kb) {
        return Ok(bnb);
    }

    let available: u64 = mature
        .iter()
        .map(|u| u.output.value.as_nexa())
        .fold(0u64, u64::saturating_add);
    let mut selected = Vec::new();
    let mut sum = 0u64;

    for utxo in mature {
        selected.push(utxo.clone());
        sum = sum.saturating_add(utxo.output.value.as_nexa());
        let fee_with_change = estimate_fee_nexa(selected.len(), 2, fee_rate_per_kb);
        let needed = target_nexa.saturating_add(fee_with_change);
        if sum >= needed {
            let raw_change = sum - needed;
            return if raw_change >= DUST_THRESHOLD_NEXA {
                Ok(CoinSelectionResult {
                    selected,
                    total_input_nexa: sum,
                    fee_nexa: fee_with_change,
                    change_nexa: raw_change,
                })
            } else {
                Ok(CoinSelectionResult {
                    selected,
                    total_input_nexa: sum,
                    fee_nexa: sum - target_nexa,
                    change_nexa: 0,
                })
            };
        }
    }

    let min_fee = estimate_fee_nexa(selected.len().max(1), 1, fee_rate_per_kb);
    Err(WalletError::InsufficientFunds {
        available,
        required: target_nexa.saturating_add(min_fee),
    })
}

#[cfg(test)]
mod tests {
    use super::{WalletUtxo, estimate_fee_nexa, select_coins};
    use crate::error::WalletError;
    use nexari_primitives::{Amount, Hash256, OutPoint, TxOut};

    fn fake_utxo(idx: u32, value: u64, height: u64, is_coinbase: bool) -> WalletUtxo {
        WalletUtxo {
            outpoint: OutPoint {
                txid: Hash256([u8::try_from(idx).unwrap_or(0); 32]),
                vout: idx,
            },
            output: TxOut {
                value: Amount::from_nexa(value),
                script_commitment: Hash256::ZERO,
                assets: Vec::new(),
                datum_hash: None,
            },
            height,
            is_coinbase,
            derivation_path: vec![44, 9332, 0, 0, idx],
        }
    }

    #[test]
    fn bnb_finds_exact_changeless_combination() {
        let base_1in = estimate_fee_nexa(1, 1, 1_000);
        let utxos = vec![
            fake_utxo(1, 50_000, 10, false),
            fake_utxo(2, 20_000 + base_1in, 10, false),
            fake_utxo(3, 15_000, 10, false),
        ];
        let res = select_coins(&utxos, 20_000, 1_000, 20, 100).expect("select");
        assert_eq!(res.selected.len(), 1);
        assert_eq!(res.selected[0].outpoint.vout, 2);
        assert_eq!(res.change_nexa, 0);
    }

    #[test]
    fn greedy_fallback_produces_change_and_skips_immature_coinbase() {
        let utxos = vec![
            fake_utxo(1, 1_000_000, 95, true), // immature at height 100 (maturity 100)
            fake_utxo(2, 100_000, 1, true),    // mature
        ];
        let res = select_coins(&utxos, 40_000, 1_000, 105, 100).expect("select");
        assert_eq!(res.selected.len(), 1);
        assert_eq!(res.selected[0].outpoint.vout, 2);
        assert!(res.change_nexa > 50_000);

        let err = select_coins(&utxos, 200_000, 1_000, 105, 100).unwrap_err();
        assert!(matches!(err, WalletError::InsufficientFunds { .. }));
    }
}
