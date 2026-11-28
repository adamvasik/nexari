//! Per-block `ASERT`/`EMA` base-target difficulty adjustment (NIP-002).

/// Minimum allowed `base_target` (prevents division by zero).
pub const MIN_BASE_TARGET: u64 = 1;

/// Maximum allowed `base_target` (prevents overflow when scaling).
pub const MAX_BASE_TARGET: u64 = u64::MAX / 2;

/// Default genesis `base_target` calibrated for initial network bootstrap.
pub const INITIAL_BASE_TARGET: u64 = u64::MAX / 1_000_000;

/// Computes the next block's `base_target` using an 8-block damped integer EMA (NIP-002).
///
/// Higher `base_target` makes finding small deadlines easier (when blocks arrive slowly);
/// lower `base_target` increases difficulty (when blocks arrive faster than `target_block_time_secs`).
pub fn next_base_target(
    prev_base_target: u64,
    actual_elapsed_secs: u64,
    target_block_time_secs: u64,
) -> u64 {
    let target = target_block_time_secs.max(1);
    let min_elapsed = (target / 2).max(1);
    let max_elapsed = target.saturating_mul(2);
    let clamped_elapsed = actual_elapsed_secs.clamp(min_elapsed, max_elapsed);

    let prev = u128::from(prev_base_target.max(MIN_BASE_TARGET));
    let numerator = prev * (7 * u128::from(target) + u128::from(clamped_elapsed));
    let denominator = 8 * u128::from(target);
    let adjusted = numerator / denominator;

    u64::try_from(adjusted)
        .unwrap_or(MAX_BASE_TARGET)
        .clamp(MIN_BASE_TARGET, MAX_BASE_TARGET)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difficulty_adjustment_tracks_cadence_and_bounds() {
        let bt = 1_000_000_000u64;
        assert_eq!(next_base_target(bt, 20, 20), bt);
        assert!(next_base_target(bt, 5, 20) < bt);
        assert!(next_base_target(bt, 60, 20) > bt);
        assert_eq!(next_base_target(MIN_BASE_TARGET, 1, 20), MIN_BASE_TARGET);
        assert_eq!(
            next_base_target(MAX_BASE_TARGET, 1_000, 20),
            MAX_BASE_TARGET
        );
    }
}
