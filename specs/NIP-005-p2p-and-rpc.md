# NIP-005: P2P Networking Protocol & JSON-RPC Interface

- **Status:** Draft
- **Author:** Nexari Contributors
- **Requires:** NIP-001, NIP-002, NIP-003

## 1. P2P Transport & Discovery (`libp2p`)

Nexari nodes communicate over **`libp2p`**:
- **Transport:** QUIC (primary) and TCP with **Noise** authenticated encryption (`XX` handshake) + Yamux multiplexing.
- **Peer Discovery:** Kademlia DHT + mDNS (local devnet) + DNS seed bootstrap + AutoNAT / Relay for NAT-traversed home nodes.
- **PubSub:** GossipSub v1.1 for low-latency block header, compact block, and transaction relay.

### 1.1 Protocol Identifiers
- `/nexari/sync/1.0.0` — Header-first sync (`GetHeaders`, `Headers`, `GetBlocks`, `Blocks`)
- `/nexari/blocks/1.0.0` — Compact block announcements & missing-tx recovery
- `/nexari/txs/1.0.0` — Transaction inventory & orphan resolution

### 1.2 DoS Hardening
- Hard frame cap: `MAX_P2P_MESSAGE_BYTES = 4_194_304` (4 MiB) enforced before allocation.
- Peer misbehavior scoring with automatic eviction & temporary IP/PeerId banning for malformed codecs, invalid PoC/VDF proofs, or unsolicited flooding.

## 2. JSON-RPC 2.0 & WebSocket API

Full nodes expose an OpenRPC-documented JSON-RPC 2.0 endpoint (default ports: `19332` mainnet, `29332` testnet, `39332` devnet, `49332` regtest) and Prometheus `/metrics`.

### Core Methods (v1)
- `nexari_getChainInfo` — Network, height, tip hash, base target, cumulative capacity-time, sync status.
- `nexari_getBlock` — Retrieve block by height or hash (verbose or canonical hex).
- `nexari_getTransaction` — Retrieve confirmed or mempool transaction.
- `nexari_sendRawTransaction` — Validate and relay a canonical hex-encoded transaction.
- `nexari_getUtxosByScript` — Fetch unspent outputs for wallet / indexer synchronization.
- `nexari_getMiningInfo` — Current height, `generation_signature`, `scoop_index`, `base_target`, and VDF state for `nexari-farmer`.
- `nexari_submitNonce` — Submit winning PoC proof / block solution from `nexari-farmer` or pool server.
- `nexari_submitVdfProof` — Submit Wesolowski VDF proof from `nexari-timelord`.
