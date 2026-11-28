# Contributing to Nexari v2

Thank you for your interest in contributing to **Nexari v2**!

## Toolchain Requirements

- **Rust:** `1.88` or newer (Edition `2024`), with `clippy` and `rustfmt` components installed
- **Node.js:** `22.6.0` or newer (for `sdk/typescript`)

## Coding Standards

- **No unsafe Rust:** All workspace crates enforce `#![forbid(unsafe_code)]` via `[workspace.lints.rust]`.
- **Linting:** Code must compile cleanly under `clippy::all` and `clippy::pedantic` (`-D warnings`).
- **Formatting:** All Rust code must conform to [rustfmt.toml](./rustfmt.toml).

## Pre-PR Verification Checklist

Run the full check suite locally before opening a pull request:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench --workspace --no-run
cd sdk/typescript && npm test
```

## Protocol & Specification Changes

Changes affecting wire serialization, hashing, consensus rules, `NexScript` opcodes/metering, or P2P/RPC interfaces must also update:

- The corresponding specification document in [specs/](./specs/) (`NIP-001`–`NIP-005`)
- Deterministic JSON test vectors in [specs/test-vectors/](./specs/test-vectors/) and their verification tests where applicable

## License

Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in Nexari v2 shall be licensed under the [Apache License, Version 2.0](./LICENSE), without any additional terms or conditions.
