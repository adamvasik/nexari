//! Protocol block subsidy emission schedule and coinbase maturity constants (NIP-002).

use nexari_primitives::{Amount, NetworkParams};

/// Default number of confirmations required before a coinbase UTXO can be spent.
pub const DEFAULT_COINBASE_MATURITY: u64 = 100;

/// Computes the exact protocol block subsidy at `height` for `params` (NIP-002).
///
/// Halves `params.initial_subsidy_nexa` every `params.halving_interval` blocks and
/// clamps to the perpetual `params.tail_emission_nexa` floor (`1.0 NEX` on all presets).
pub fn block_subsidy(height: u64, params: &NetworkParams) -> Amount {
    if params.halving_interval == 0 {
        return Amount::from_nexa(params.tail_emission_nexa);
    }

    let halvings = height / params.halving_interval;
    let halved = if halvings >= 64 {
        0
    } else {
        params.initial_subsidy_nexa >> halvings
    };

    Amount::from_nexa(halved.max(params.tail_emission_nexa))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexari_primitives::{NEXA_PER_NEX, Network};

    #[test]
    fn mainnet_emission_schedule_and_tail_floor() {
        let params = Network::Mainnet.params();

        assert_eq!(block_subsidy(0, &params), Amount::from_nex(25).unwrap());
        assert_eq!(
            block_subsidy(params.halving_interval - 1, &params),
            Amount::from_nex(25).unwrap()
        );
        assert_eq!(
            block_subsidy(params.halving_interval, &params),
            Amount::from_nexa(1_250_000_000)
        );
        assert_eq!(
            block_subsidy(params.halving_interval * 2, &params),
            Amount::from_nexa(625_000_000)
        );
        assert_eq!(
            block_subsidy(params.halving_interval * 5, &params),
            Amount::from_nexa(NEXA_PER_NEX)
        );
        assert_eq!(
            block_subsidy(u64::MAX, &params),
            Amount::from_nexa(NEXA_PER_NEX)
        );
    }
}
