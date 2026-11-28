# Nexari Improvement Proposals (NIPs) & Protocol Specifications

This directory contains the formal specifications for **Nexari v2**, a Proof-of-Capacity Layer-1 blockchain built on an extended UTXO (`eUTXO`) model with programmable covenants (`NexScript`), native assets, and VDF-anchored capacity consensus (`NexPoC`).

## NIP Registry

| NIP | Title | Status | Target Crate(s) |
| :--- | :--- | :--- | :--- |
| [NIP-001](./NIP-001-canonical-codec-and-hashing.md) | Canonical Binary Codec & Domain-Separated Hashing | Draft | `nexari-primitives`, `nexari-crypto` |
| [NIP-002](./NIP-002-nexpoc-consensus.md) | NexPoC Consensus (Plots, VDF, Commitments, Fork Choice & Emission) | Draft | `nexari-poc`, `nexari-consensus` |
| [NIP-003](./NIP-003-eutxo-transactions-and-assets.md) | eUTXO Transaction Format, Witness Separation & Native Assets | Draft | `nexari-primitives`, `nexari-consensus` |
| [NIP-004](./NIP-004-nexscript-vm.md) | NexScript VM, Metering, Taproot/MAST & Covenants | Draft | `nexari-script` |
| [NIP-005](./NIP-005-p2p-and-rpc.md) | P2P Networking Protocol & JSON-RPC / OpenRPC Interface | Draft | `nexari-p2p`, `nexari-rpc` |

## Network Parameters

| Parameter | `mainnet` | `testnet` | `devnet` | `regtest` |
| :--- | :--- | :--- | :--- | :--- |
| **Bech32m HRP** | `nex` | `tnex` | `dnex` | `rnex` |
| **P2P Magic** | `0x4e, 0x58, 0x52, 0x31` (`NXR1`) | `0x4e, 0x58, 0x54, 0x31` (`NXT1`) | `0x4e, 0x58, 0x44, 0x31` (`NXD1`) | `0x4e, 0x58, 0x52, 0x54` (`NXRT`) |
| **Default P2P Port** | `19333` | `29333` | `39333` | `49333` |
| **Default RPC Port** | `19332` | `29332` | `39332` | `49332` |
| **Target Block Time** | `20` s | `20` s | `10` s | `5` s |
| **Initial Subsidy** | `25.00000000 NEX` | `25.00000000 NEX` | `25.00000000 NEX` | `25.00000000 NEX` |
| **Halving Interval** | `3,153,600` blocks (~2 yrs) | `3,153,600` blocks | `100,000` blocks | `150` blocks |
| **Tail Emission Floor** | `1.00000000 NEX` | `1.00000000 NEX` | `1.00000000 NEX` | `1.00000000 NEX` |
| **VDF Iterations / Block** | `1,000,000` | `500,000` | `10,000` | `100` |
| **Min Plot Nonces** | `4,096` (1 GiB) | `256` (64 MiB) | `16` (4 MiB) | `4` (1 MiB) |
