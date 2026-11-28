# Nexari v2 — Testnet Launch, Benchmarking & Security Audit Checklist

## 1. Staged Network Rollout

1. **Local Multi-Node Devnet (`regtest`)**
   - Verify consensus, P2P compact-block relay, VDF timings, and pool shares locally:
     ```bash
     cargo run --bin nexari-cli -- devnet up --nodes 3 --blocks 10 --work-dir ./devnet-data
     ```
2. **Public Incentivized Farming Testnet (`testnet`)**
   - Launch seed node(s) with [config/testnet.toml](../config/testnet.toml):
     ```bash
     cargo run --release --bin nexarid -- --config config/testnet.toml
     cargo run --release --bin nexari-timelord -- --network testnet --node-rpc http://127.0.0.1:29332 --daemon
     cargo run --release --bin nexari-pool -- --bind 127.0.0.1:29400 --node-rpc http://127.0.0.1:29332
     cargo run --release --bin nexari-explorer -- --bind 127.0.0.1:29480 --node-rpc http://127.0.0.1:29332
     ```
   - Stress targets: concurrent multi-drive HDD/NVMe plot scanning, VDF cadence (`20s` blocks), Plot-NFT pool switching under reorgs, and Prometheus `/metrics` telemetry.

## 2. Reproducible Benchmarks & Continuous Fuzzing

- **Microbenchmarks (`criterion`):**
  ```bash
  cargo bench --workspace
  ```
  Measures `NexPlot v1` nonce generation & scoop verification (`nexari-poc`), `NexLang` compilation, static analysis, and `NexScript` execution throughput (`nexari-script`).
- **Fuzz Targets (`cargo-fuzz` inside `fuzz/`):**
  - `decode_tx`: transaction & witness canonical codec bounds (`nexari-primitives`)
  - `decode_block_header`: block header & VDF payload decoding (`nexari-primitives`)
  - `script_vm`: arbitrary `NexScript` bytecode metering & panic safety (`nexari-script`)
  - `poc_verify`: `NexPlot v1` header parser & `CompactBlock` framing (`nexari-poc`, `nexari-p2p`)

## 3. Third-Party Audit Scope

| Audit Area | In-Scope Crates / Specs | Primary Invariants |
| :--- | :--- | :--- |
| **Canonical Serialization & Hashing** | `specs/NIP-001*`, `nexari-primitives`, `nexari-crypto` | Non-malleable LE codec, minimal `CompactSize`, strict `Ed25519` + BLAKE3 domain separation |
| **PoC & Class-Group VDF Consensus** | `specs/NIP-002*`, `nexari-poc`, `nexari-crypto::vdf`, `nexari-consensus` | Scoop verification, Wesolowski proof soundness, base-target bounds, atomic reorgs, equivocation fraud proofs |
| **eUTXO, Assets & `NexScript` / `NexLang`** | `specs/NIP-003*`, `specs/NIP-004*`, `nexari-script`, `nexari-mempool` | Supply & native-asset conservation, `CU` DOS caps, canonical `SigHash`, compiler soundness |
| **Networking, Wallet & Key Custody** | `specs/NIP-005*`, `nexari-p2p`, `nexari-rpc`, `nexari-wallet-core` | Bounded P2P framing (`4 MiB`), peer ban scoring, `SLIP-10` derivation, `Argon2id` + AEAD zeroization |

## 4. Mainnet Genesis Readiness Gate

- Zero compiler/clippy warnings (`cargo clippy --workspace --all-targets -- -D warnings`)
- Full workspace unit, property, P2P, RPC, wallet, chaos, and SDK tests green in CI (Linux & Windows)
- Independent audit remediation signed off before freezing mainnet `GENESIS_TIMESTAMP` & [config/mainnet.toml](../config/mainnet.toml).
