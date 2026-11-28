# Nexari v2

**Nexari v2** is a Proof-of-Capacity (`NexPoC`) Layer-1 blockchain written in pure safe Rust (`#![forbid(unsafe_code)]`), built on an extended-UTXO (`eUTXO`) model with Taproot/MAST covenants (`NexScript` + `NexLang`), first-class native assets, Wesolowski class-group VDF anti-grinding consensus, `libp2p` compact-block networking, and an HD wallet ecosystem.

> [!WARNING]
> **Pre-Audit Experimental Software:** Nexari v2 is under active development and has **not** yet undergone an independent third-party security audit. Mainnet genesis parameters (`GENESIS_TIMESTAMP`) and bootstrap peers are not finalized. Do not use this software to store or transact real value until the readiness gates in [docs/TESTNET_AND_AUDIT.md](./docs/TESTNET_AND_AUDIT.md) are completed. See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Key Design Pillars

- **`NexPoC` Consensus ([NIP-002](./specs/NIP-002-nexpoc-consensus.md)):** Memory-hard `NexPlot v1` disk plots (`256 KiB` / nonce, `4,096` scoops), Wesolowski class-group VDF challenge infusion, bounded `PoC+` commitments, non-custodial `Plot-NFT` pooling, ASERT/EMA per-block retargeting, heaviest cumulative capacity-time fork choice, and slashable equivocation fraud proofs.
- **Fair Monetary Policy ([NIP-002](./specs/NIP-002-nexpoc-consensus.md)):** `0 NEX` premine, `25.00000000 NEX` initial block subsidy (`1 NEX = 100,000,000 nexa`), halving every `3,153,600` blocks (~2 years at `20s`/block), and a perpetual `1.00000000 NEX` tail emission floor.
- **`eUTXO`, `NexScript` & `NexLang` ([NIP-003](./specs/NIP-003-eutxo-transactions-and-assets.md), [NIP-004](./specs/NIP-004-nexscript-vm.md)):** Witness-separated transactions (`TxId` vs `WTxId`), native tokens/NFTs, Taproot/MAST spend paths, Compute Unit (`CU`) metering, bounded transaction introspection, and the typed `NexLang` contract compiler + debugger.
- **Full Ecosystem Stack ([NIP-001](./specs/NIP-001-canonical-codec-and-hashing.md), [NIP-005](./specs/NIP-005-p2p-and-rpc.md)):** ACID `redb` chain storage with atomic reorgs, CPFP/RBF unified mempool, `libp2p` (`TCP` + `Noise` + `Yamux` + `GossipSub` + `Kademlia`), JSON-RPC 2.0 + WebSocket + Prometheus `/metrics`, BIP-39/SLIP-10 HD wallet + `ratatui` TUI, reference `Stratum-PoC` pool server, block explorer + farming calculator, and TypeScript SDK.

## Workspace Layout

```text
nexari/
├── specs/                     # Formal NIPs (001–005) and deterministic JSON test vectors
├── config/                    # Ready-to-run testnet.toml & mainnet.toml presets
├── docs/                      # Public testnet, benchmarking, and security audit checklist
├── fuzz/                      # cargo-fuzz targets (decode_tx, decode_block_header, script_vm, poc_verify)
├── sdk/typescript/            # Official zero-dependency @nexari/sdk client & farming calculator
├── crates/
│   ├── nexari-primitives/     # Canonical LE codec, BLAKE3 domain hashing, Bech32m Address, Tx, Block
│   ├── nexari-crypto/         # Ed25519 strict/batch verify, Merkle, MMR, Taproot/MAST, Class-Group VDF
│   ├── nexari-poc/            # NexPlot v1 generation, scoop extraction/verify, EMA difficulty retargeting
│   ├── nexari-script/         # Metered NexScript VM, NexLang compiler, disassembler, analyzer, debugger
│   ├── nexari-consensus/      # Validation, heaviest-work fork choice, atomic reorgs, genesis & slashing
│   ├── nexari-storage/        # ChainStore trait & pure-Rust ACID redb backend with UTXO/undo indexing
│   ├── nexari-mempool/        # CPFP package mempool, opt-in RBF, orphan pool, disk persistence
│   ├── nexari-p2p/            # libp2p swarm, compact blocks, bounded-frame sync codec, peer scoring
│   ├── nexari-rpc/            # axum JSON-RPC 2.0 server, /ws subscriptions, Prometheus /metrics
│   └── nexari-wallet-core/    # BIP-39, SLIP-10 Ed25519, Argon2id keystore, BnB coin selection, PSBT
└── bins/
    ├── nexarid/               # Full node daemon (TOML/CLI config, P2P + RPC + sync + graceful shutdown)
    ├── nexari-plotter/        # Multi-threaded NexPlot v1 plot generator & verifier
    ├── nexari-farmer/         # PoC plot scanner & async daemon farmer
    ├── nexari-timelord/       # Wesolowski VDF prover & async daemon service
    ├── nexari-wallet/         # HD wallet CLI & ratatui TUI (PSBT, Plot-NFT, BnB send)
    ├── nexari-cli/            # Developer CLI (RPC, NexLang compile/analyze/debug, devnet up)
    ├── nexari-pool/           # Reference Stratum-PoC pool server (PPLNS accounting & /metrics)
    └── nexari-explorer/       # Lightweight block explorer web UI & farming profitability calculator
```

## Build, Test, Benchmark & SDK

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo bench --workspace --no-run
```

Run a 1-command local multi-node `Regtest` devnet:

```bash
cargo run --bin nexari-cli -- devnet up --nodes 3 --blocks 5
```

TypeScript SDK tests (Node >= 22.6):

```bash
cd sdk/typescript && npm test
```

See [docs/TESTNET_AND_AUDIT.md](./docs/TESTNET_AND_AUDIT.md) for testnet deployment, fuzzing, and security audit procedures.

## Security, Contributing & License

- **Security:** `nexari-rpc` provides no built-in authentication or rate limiting and must remain bound to localhost (`127.0.0.1`). Please report vulnerabilities privately per [SECURITY.md](./SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](./CONTRIBUTING.md) for coding standards and PR verification steps.
- **License:** Licensed under the [Apache License, Version 2.0](./LICENSE).
