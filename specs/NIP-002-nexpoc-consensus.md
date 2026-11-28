# NIP-002: NexPoC Consensus

- **Status:** Draft
- **Author:** Nexari Contributors
- **Requires:** NIP-001

## 1. Overview

**NexPoC** is Nexari's hardened Proof-of-Capacity consensus protocol. It combines:
1. **TMTO-resistant `NexPlot v1` disk plots** (`256 KiB` per nonce, `4,096` scoops × `64` bytes).
2. **Wesolowski Verifiable Delay Function (VDF)** over imaginary quadratic class groups (no trusted setup) to prevent challenge grinding and long-range rewrites.
3. **Optional PoC+ Capacity Commitment** (time-locked NEX collateral) for bounded effective-capacity multipliers.
4. **Native Non-Custodial Plot-NFT Pooling** via `NexScript` covenants (re-assignable without re-plotting).
5. **Heaviest Cumulative Capacity-Time** fork choice and **slashable equivocation fraud proofs**.

## 2. Plot Format (`NexPlot v1`)

### 2.1 Plot ID Derivation
Each plot file is cryptographically bound to a farmer's plot public key (`[u8; 32]`) and a pool/solo contract commitment (`Hash256`, which is `Hash256::ZERO` for solo or the Plot-NFT contract hash for pooling):

```text
PlotId = BLAKE3("nexari.plot.id.v1" || plot_pubkey || pool_contract_hash)
```

### 2.2 Nonce & Scoop Geometry
- `SCOOPS_PER_NONCE = 4096`
- `SCOOP_SIZE_BYTES = 64`
- `NONCE_SIZE_BYTES = 4096 * 64 = 262_144` bytes (`256 KiB` per nonce)

For each nonce `n`:
1. Seed generation uses `BLAKE3("nexari.plot.nonce.v1" || PlotId || u64_le(n))`.
2. Plotting performs a memory-hard mixing pass across `8,192` 32-byte hashes (`256 KiB` scratchpad) followed by final scoop-pair permutation (`scoop[s] = (hash[2s], hash[8191 - 2s])`), making on-the-fly GPU decompression during a short VDF infusion window strictly uneconomical compared to sequential disk I/O.
3. At farming time, only **1 scoop (64 bytes)** per plotted nonce is read for a given height's scoop index `s in 0..4096`.

## 3. VDF Infusion & Challenge Chain

To eliminate block-content grinding and nothing-at-stake history rewrites:
- Each block's challenge (`generation_signature`) is derived from the previous block's VDF output (`vdf_output`) and height — **independent of the transaction Merkle root**:
  ```text
  generation_signature = BLAKE3("nexari.poc.challenge.v1" || prev_vdf_output || u64_le(height))
  scoop_index = u64_le(generation_signature[0..8]) % 4096
  ```
- Permissionless **Timelords** advance the sequential Wesolowski VDF by `vdf_iterations_per_block` steps (`1,000,000` on mainnet) and attach the $O(\log T)$ proof `(vdf_output, vdf_proof)` to the block.

## 4. Deadline Math & PoC+ Commitment

Given the 64-byte winning scoop:
```text
quality_hash = BLAKE3("nexari.poc.quality.v1" || generation_signature || scoop)
quality      = u64_le(quality_hash[0..8])
raw_deadline = quality / base_target
```

Farmers may optionally reference a time-locked PoC+ commitment UTXO to scale their effective deadline via a bounded multiplier in basis points (`10_000 bps = 1.0x`):
- Minimum multiplier (no commitment): `MIN_COMMITMENT_BPS = 1_250` (`0.125x` effective capacity)
- Maximum multiplier (full commitment): `MAX_COMMITMENT_BPS = 80_000` (`8.0x` effective capacity)

`effective_deadline = (raw_deadline * 10_000) / effective_multiplier_bps`.

## 5. Difficulty Adjustment, Fork Choice & Slashing

- **Ideal Block Time:** `20` seconds (`mainnet` / `testnet`).
- **Per-Block Difficulty Retargeting:** ASERT / exponentially-weighted moving average adjusts `base_target` every block to keep block cadence centered on `target_block_time_secs` without epoch-boundary oscillation.
- **Fork Choice:** Nodes select the valid chain with the **highest cumulative capacity-time** ($\sum (2^{64} / \text{base\_target})$).
- **Equivocation Slashing:** Every block header is signed by the winning plot's Ed25519 key. Submitting two distinct valid blocks at the same height signed by the same `PlotId` constitutes an on-chain slashable equivocation fraud proof.

## 6. Monetary Policy & Emission Schedule

- **Unit:** `1 NEX = 100_000_000 nexa`.
- **Premine:** `0 NEX` (100% fair emission).
- **Initial Block Subsidy:** `25.00000000 NEX` (`2_500_000_000 nexa`).
- **Halving Interval:** Every `3,153,600` blocks (~2 years at 20s/block).
- **Tail Emission Floor:** `1.00000000 NEX` (`100_000_000 nexa`) per block forever once halving would otherwise drop below `1.0 NEX`.
  ```text
  halved = initial_subsidy >> min(height / halving_interval, 63)
  subsidy = max(halved, tail_emission_floor)
  ```
