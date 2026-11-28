//! Memory-hard `NexPlot v1` nonce generation, scoop extraction, and deadline math (NIP-002).

use crate::{
    MAX_COMMITMENT_BPS, MIN_COMMITMENT_BPS, NONCE_SIZE_BYTES, PlotId, PocError, SCOOP_SIZE_BYTES,
    SCOOPS_PER_NONCE,
};
use nexari_primitives::{Hash256, HashDomain};

/// Number of 32-byte hashes per plotted nonce (`8,192 * 32 = 262,144` bytes).
pub const HASHES_PER_NONCE: usize = 8_192;

const HASH_SIZE: usize = 32;
const LOOKBACK_BYTES: usize = 4_096;

/// Deterministically generates a `256 KiB` `NexPlot v1` nonce with mirror-pair scoop shuffling.
pub fn generate_nonce(plot_id: PlotId, nonce: u64) -> Box<[u8; NONCE_SIZE_BYTES]> {
    let mut seed_input = [0u8; 40];
    seed_input[..32].copy_from_slice(plot_id.0.as_bytes());
    seed_input[32..40].copy_from_slice(&nonce.to_le_bytes());
    let seed = Hash256::domain_hash(HashDomain::PlotNonce, &seed_input);

    let mut raw = vec![0u8; NONCE_SIZE_BYTES];
    for i in (0..HASHES_PER_NONCE).rev() {
        let offset = i * HASH_SIZE;
        let dep_start = offset + HASH_SIZE;
        let dep_end = (dep_start + LOOKBACK_BYTES).min(NONCE_SIZE_BYTES);

        let mut hasher = blake3::Hasher::new();
        hasher.update(seed.as_bytes());
        hasher.update(&u32::try_from(i).expect("i < 8192").to_le_bytes());
        hasher.update(&raw[dep_start..dep_end]);
        raw[offset..offset + HASH_SIZE].copy_from_slice(hasher.finalize().as_bytes());
    }

    let mut final_hasher = blake3::Hasher::new();
    final_hasher.update(&raw);
    final_hasher.update(seed.as_bytes());
    let final_mask = *final_hasher.finalize().as_bytes();

    for chunk in raw.as_chunks_mut::<HASH_SIZE>().0 {
        for (byte, mask) in chunk.iter_mut().zip(final_mask.iter()) {
            *byte ^= *mask;
        }
    }

    let mut shuffled = vec![0u8; NONCE_SIZE_BYTES];
    let scoops_usize = usize::try_from(SCOOPS_PER_NONCE).expect("4096 fits in usize");
    for s in 0..scoops_usize {
        let low_src = (2 * s) * HASH_SIZE;
        let high_src = (HASHES_PER_NONCE - 1 - 2 * s) * HASH_SIZE;
        let dst = s * SCOOP_SIZE_BYTES;
        shuffled[dst..dst + HASH_SIZE].copy_from_slice(&raw[low_src..low_src + HASH_SIZE]);
        shuffled[dst + HASH_SIZE..dst + SCOOP_SIZE_BYTES]
            .copy_from_slice(&raw[high_src..high_src + HASH_SIZE]);
    }

    shuffled
        .into_boxed_slice()
        .try_into()
        .expect("exact NONCE_SIZE_BYTES length")
}

/// Extracts the `64`-byte scoop at `scoop_index` from a generated nonce buffer.
pub fn extract_scoop(
    nonce_data: &[u8; NONCE_SIZE_BYTES],
    scoop_index: u16,
) -> Result<[u8; SCOOP_SIZE_BYTES], PocError> {
    if u64::from(scoop_index) >= SCOOPS_PER_NONCE {
        return Err(PocError::InvalidScoopIndex(scoop_index));
    }
    let start = usize::from(scoop_index) * SCOOP_SIZE_BYTES;
    let mut scoop = [0u8; SCOOP_SIZE_BYTES];
    scoop.copy_from_slice(&nonce_data[start..start + SCOOP_SIZE_BYTES]);
    Ok(scoop)
}

/// Recomputes `(plot_id, nonce, scoop_index)` and verifies `claimed_scoop` matches identically.
pub fn verify_scoop(
    plot_id: PlotId,
    nonce: u64,
    scoop_idx: u16,
    claimed_scoop: &[u8; SCOOP_SIZE_BYTES],
) -> bool {
    if u64::from(scoop_idx) >= SCOOPS_PER_NONCE {
        return false;
    }
    let nonce_data = generate_nonce(plot_id, nonce);
    extract_scoop(&nonce_data, scoop_idx).is_ok_and(|expected| expected == *claimed_scoop)
}

/// Derives `generation_signature = BLAKE3("nexari.poc.challenge.v1" || prev_vdf_output || u64_le(height))`.
pub fn derive_generation_signature(prev_vdf_output: &[u8], height: u64) -> Hash256 {
    let mut payload = Vec::with_capacity(prev_vdf_output.len() + 8);
    payload.extend_from_slice(prev_vdf_output);
    payload.extend_from_slice(&height.to_le_bytes());
    Hash256::domain_hash(HashDomain::PocChallenge, &payload)
}

/// Extracts the deterministic scoop index (`0..4096`) from `generation_signature`.
pub fn scoop_index(generation_signature: &Hash256) -> u16 {
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&generation_signature.as_bytes()[..8]);
    let raw = u64::from_le_bytes(first8);
    u16::try_from(raw % SCOOPS_PER_NONCE).expect("modulo 4096 fits in u16")
}

/// Computes `quality = u64_le(BLAKE3("nexari.poc.quality.v1" || generation_signature || scoop)[0..8])`.
pub fn compute_quality(generation_signature: &Hash256, scoop: &[u8; SCOOP_SIZE_BYTES]) -> u64 {
    let mut payload = [0u8; 96];
    payload[..32].copy_from_slice(generation_signature.as_bytes());
    payload[32..96].copy_from_slice(scoop);
    let digest = Hash256::domain_hash(HashDomain::PocQuality, &payload);
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(first8)
}

/// Computes the `PoC+` effective deadline in seconds from `quality`, `base_target`, and `commitment_bps`.
pub fn compute_effective_deadline(
    quality: u64,
    base_target: u64,
    commitment_bps: u64,
) -> Result<u64, PocError> {
    if base_target == 0 {
        return Err(PocError::InvalidParameter(
            "base_target must be non-zero".to_owned(),
        ));
    }
    if !(MIN_COMMITMENT_BPS..=MAX_COMMITMENT_BPS).contains(&commitment_bps) {
        return Err(PocError::InvalidParameter(format!(
            "commitment_bps {commitment_bps} outside [{MIN_COMMITMENT_BPS}, {MAX_COMMITMENT_BPS}]"
        )));
    }
    let raw_deadline = quality / base_target;
    let effective = (u128::from(raw_deadline) * 10_000) / u128::from(commitment_bps);
    Ok(u64::try_from(effective).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_generation_is_deterministic_and_verifiable() {
        let plot_id = PlotId::derive(&[3u8; 32], &Hash256::ZERO);
        let nonce_a = generate_nonce(plot_id, 7);
        let nonce_b = generate_nonce(plot_id, 7);
        assert_eq!(nonce_a, nonce_b);

        let gen_sig = derive_generation_signature(&[0xAB; 32], 1);
        let idx = scoop_index(&gen_sig);
        let mut scoop = extract_scoop(&nonce_a, idx).unwrap();
        assert!(verify_scoop(plot_id, 7, idx, &scoop));

        scoop[0] ^= 0xFF;
        assert!(!verify_scoop(plot_id, 7, idx, &scoop));
    }

    #[test]
    fn commitment_multiplier_scales_deadline_inversely() {
        let base = compute_effective_deadline(100_000, 1_000, 10_000).unwrap();
        let boosted = compute_effective_deadline(100_000, 1_000, 40_000).unwrap();
        let floor = compute_effective_deadline(100_000, 1_000, MIN_COMMITMENT_BPS).unwrap();
        assert_eq!(base, 100);
        assert_eq!(boosted, 25);
        assert_eq!(floor, 800);
    }
}
