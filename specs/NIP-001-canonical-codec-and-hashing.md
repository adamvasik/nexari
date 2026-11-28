# NIP-001: Canonical Binary Codec & Domain-Separated Hashing

- **Status:** Draft
- **Author:** Nexari Contributors
- **Requires:** None

## 1. Motivation

Consensus-critical serialization and hashing MUST be 100% deterministic across CPU architectures, endianness, languages, and client implementations. Generic formats such as Serde+CBOR allow non-canonical map ordering, indeterminate-length containers, and subtle encoding differences that can split consensus.

NIP-001 defines:
1. A strict little-endian canonical binary codec (`Encode` / `Decode`).
2. Strict `CompactSize` variable-length integer encoding with mandatory minimality checks.
3. Domain-separated **BLAKE3-256** hashing for every consensus object.

## 2. Canonical Binary Codec

### 2.1 Primitive Encodings
All fixed-width integers are encoded in **little-endian** byte order:
- `u8`: 1 byte
- `u16`: 2 bytes (LE)
- `u32`: 4 bytes (LE)
- `u64`: 8 bytes (LE)
- `[u8; 32]`: 32 raw bytes in exact order (no length prefix)

### 2.2 `CompactSize` Variable-Length Integers
`CompactSize` encodes an unsigned 64-bit integer `n` in 1, 3, 5, or 9 bytes:

| Value Range | Prefix Byte | Payload | Total Bytes |
| :--- | :--- | :--- | :--- |
| `0 ..= 252` (`0x00 ..= 0xFC`) | `n as u8` | None | 1 |
| `253 ..= 65535` (`0xFD ..= 0xFFFF`) | `0xFD` | `u16` LE | 3 |
| `65536 ..= 4294967295` (`0x10000 ..= 0xFFFF_FFFF`) | `0xFE` | `u32` LE | 5 |
| `4294967296 ..= u64::MAX` | `0xFF` | `u64` LE | 9 |

**Strict Consensus Rules:**
1. **Minimal Encoding:** A decoder MUST reject any `CompactSize` whose decoded value could have been encoded in fewer bytes (e.g. `0xFD 0xFC 0x00` for `252` MUST fail with `NonCanonicalCompactSize`).
2. **Exact Consumption:** Top-level consensus object decoding (`decode_exact`) MUST reject any payload containing trailing unread bytes (`TrailingBytes`).
3. **Allocation Cap:** Variable-length byte vectors (`Vec<u8>`) are length-prefixed with `CompactSize` and MUST NOT exceed `MAX_CODEC_VEC_LEN = 4_194_304` (4 MiB). Decoders MUST check the length bound before allocating.

### 2.3 Composite Encodings
- `Vec<u8>`: `CompactSize(len)` followed by `len` raw bytes.
- `Option<T>`: `0x00` for `None`; `0x01` followed by `Encode(T)` for `Some(T)`. Any tag byte other than `0x00` or `0x01` MUST be rejected (`InvalidEnumTag`).

## 3. Domain-Separated BLAKE3 Hashing

All consensus hashes in Nexari v2 are 256-bit digests (`Hash256([u8; 32])`) computed with **BLAKE3** using explicit ASCII domain-separation prefixes:

```text
Hash256(domain, payload) = BLAKE3(domain_tag || payload)
```

where `domain_tag` is the exact UTF-8/ASCII byte sequence listed below (no null terminator):

| Enum Variant | Exact Domain Tag | Usage |
| :--- | :--- | :--- |
| `TxId` | `nexari.txid.v1` | Non-witness transaction identifier |
| `WTxId` | `nexari.wtxid.v1` | Witness-committing transaction identifier |
| `BlockHeader` | `nexari.header.v1` | Block header hash |
| `MerkleLeaf` | `nexari.merkle.leaf.v1` | Merkle tree leaf hash |
| `MerkleNode` | `nexari.merkle.node.v1` | Merkle tree internal node hash |
| `SigHash` | `nexari.sighash.v1` | Signature digest preimage |
| `PlotId` | `nexari.plot.id.v1` | Deterministic plot identifier |
| `PlotNonce` | `nexari.plot.nonce.v1` | Plot nonce generation seed |
| `PocChallenge` | `nexari.poc.challenge.v1` | Generation signature / challenge derivation |
| `PocQuality` | `nexari.poc.quality.v1` | Scoop proof quality evaluation |

## 4. Test Vectors

Canonical test vectors are pinned in [specs/test-vectors/nip001-codec-and-hash.json](./test-vectors/nip001-codec-and-hash.json) and verified continuously by integration tests in `nexari-primitives`.
