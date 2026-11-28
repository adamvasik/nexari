//! Cumulative capacity-time chainwork calculations for fork choice (NIP-002).

use crate::ConsensusError;

/// Computes the capacity-time work contributed by a single block with `base_target`.
pub const fn block_work(base_target: u64) -> u128 {
    let divisor = if base_target == 0 { 1 } else { base_target };
    let work = (1u128 << 64) / (divisor as u128);
    if work == 0 { 1 } else { work }
}

/// Adds a block's work to `parent_work`, rejecting `u128` overflow.
pub fn cumulative_work(parent_work: u128, base_target: u64) -> Result<u128, ConsensusError> {
    parent_work
        .checked_add(block_work(base_target))
        .ok_or(ConsensusError::ArithmeticOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_base_target_yields_higher_work() {
        assert!(block_work(500) > block_work(1_000));
        assert!(block_work(u64::MAX) >= 1);
    }
}
