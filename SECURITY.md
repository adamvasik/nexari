# Security Policy

> [!WARNING]
> **Pre-Audit Experimental Software:** Nexari v2 has not yet undergone an independent third-party security audit. Do not use this software to store or transact real value on mainnet until the readiness gates in [docs/TESTNET_AND_AUDIT.md](./docs/TESTNET_AND_AUDIT.md) are completed.

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues, pull requests, or discussions.**

Report suspected vulnerabilities privately via GitHub Security Advisories:

- <https://github.com/adamvasik/nexari/security/advisories/new>

When submitting a report, please include:

- A clear description of the issue and affected crate(s) or binary(ies)
- Reproduction steps, proof-of-concept input, or failing test case
- Expected vs. observed behavior and potential impact

## High-Impact Security Scope

The following components are in primary security scope (see [docs/TESTNET_AND_AUDIT.md](./docs/TESTNET_AND_AUDIT.md) for invariants):

- **Consensus & Validation (`nexari-consensus`, `nexari-poc`, `nexari-mempool`):** block/transaction validation, emission & supply conservation, atomic reorgs, equivocation proofs, PoC/deadline verification
- **Cryptography & VDF (`nexari-crypto`, `nexari-primitives`):** canonical binary codec, domain-separated BLAKE3 hashing, Ed25519 strict/batch verification, Taproot/MAST commitments, Wesolowski class-group VDF soundness
- **Smart Contracts (`nexari-script`):** `NexScript` VM execution, Compute Unit (`CU`) metering, panic safety, `NexLang` compiler soundness
- **Wallet & Custody (`nexari-wallet-core`, `nexari-wallet`):** BIP-39/SLIP-10 derivation, `Argon2id` + `ChaCha20-Poly1305` keystore encryption, key zeroization, PSBT signing
- **Networking & RPC (`nexari-p2p`, `nexari-rpc`):** bounded P2P framing, peer ban scoring, DoS resistance, JSON-RPC / WebSocket input handling

## Operational Security Note (`nexari-rpc`)

The node JSON-RPC server (`nexari-rpc`) provides **no built-in authentication or rate limiting** and is intended strictly for localhost access (`127.0.0.1`). Do not expose `rpc_bind` to untrusted networks without placing it behind an authenticating reverse proxy or firewall.
