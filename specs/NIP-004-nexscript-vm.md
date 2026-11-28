# NIP-004: NexScript VM, Metering & Covenants

- **Status:** Draft
- **Author:** Nexari Contributors
- **Requires:** NIP-001, NIP-003

## 1. Execution Model & Resource Limits

**NexScript v1** is a deterministic, metered, stack-based eUTXO predicate VM designed for parallel transaction validation, Taproot/MAST privacy, and bounded covenants.

| Resource Limit | Constant | Value |
| :--- | :--- | :--- |
| Max Compute Units per Input | `MAX_INPUT_CU` | `100,000` CU |
| Max Compute Units per Transaction | `MAX_TX_CU` | `2,000,000` CU |
| Max Compute Units per Block | `MAX_BLOCK_CU` | `20,000,000` CU |
| Max Stack Depth (main + alt) | `MAX_STACK_DEPTH` | `256` items |
| Max Stack Item Size | `MAX_STACK_ITEM_BYTES` | `520` bytes |
| Max Multisig Pubkeys | `MAX_MULTISIG_KEYS` | `20` keys |

Scripts must satisfy the **Clean Stack** rule: execution succeeds only when the script exits normally with balanced conditionals and exactly **1 truthy item** remaining on the main stack.

## 2. Taproot / MAST Commitments & Witness Layout

An output commits to a 32-byte commitment:

```text
script_commitment = BLAKE3("nexari.taproot.commit.v1" || internal_pubkey || (0x00 | 0x01 || mast_root))
```

where each MAST leaf hash is `BLAKE3("nexari.merkle.leaf.v1" || leaf_version || CompactSize(len) || script)` (`TAPLEAF_VERSION_V1 = 0x01`) and internal nodes sort children lexicographically (`BLAKE3("nexari.merkle.node.v1" || min(a, b) || max(a, b))`).

### 2.1 Key-Path Witness (`tag = 0x00`) — `550` CU
`witness.items = [ [0x00], internal_pubkey (32B), mast_root_opt (0B or 32B), sig_with_sighash (65B) ]`

### 2.2 Script-Path Witness (`tag = 0x01`) — Metered by VM
`witness.items = [ [0x01], internal_pubkey (32B), [leaf_version (1B)], leaf_script, packed_merkle_path (32B * k), ...initial_stack_args ]`

Signatures are `64`-byte strict Ed25519 signatures followed by a `1`-byte `SighashType` flag (`0x01` All, `0x02` None, `0x03` Single, optionally OR'd with `0x80` `ANYONECANPAY`).

## 3. Opcode Table & CU Costs

| Opcode(s) | Byte(s) | Base CU | Description |
| :--- | :--- | :--- | :--- |
| `OP_0` | `0x00` | `1` | Push empty byte slice (`false`) |
| Direct Push `1..=75` | `0x01..0x4b` | `1` | Push `N` literal bytes |
| `OP_PUSHDATA1/2/4` | `0x4c..0x4e` | `2` | Push length-prefixed bytes (`<= 520` bytes) |
| `OP_1NEGATE`, `OP_1 .. OP_16` | `0x4f`, `0x51..0x60` | `1` | Push `-1` or `1..16` |
| `OP_NOP`, `OP_IF`, `OP_NOTIF`, `OP_ELSE`, `OP_ENDIF` | `0x61, 0x63, 0x64, 0x67, 0x68` | `2` | Structured control flow (`1` CU when skipped) |
| `OP_VERIFY`, `OP_RETURN` | `0x69, 0x6a` | `2` | Assertion / provable unspendable fail |
| `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_2DUP`, `OP_DROP`, `OP_DUP`, `OP_OVER`, `OP_ROT`, `OP_SWAP`, `OP_SIZE` | `0x6b, 0x6c, 0x6e, 0x75, 0x76, 0x78, 0x7b, 0x7c, 0x82` | `2` | Stack manipulation |
| `OP_EQUAL`, `OP_EQUALVERIFY` | `0x87, 0x88` | `4` | Byte-slice equality |
| `OP_NOT`, `OP_ADD`, `OP_SUB`, `OP_BOOLAND`, `OP_BOOLOR`, `OP_NUMEQUAL`, `OP_NUMEQUALVERIFY`, `OP_LT`, `OP_GT`, `OP_LE`, `OP_GE` | `0x91, 0x93, 0x94, 0x9a..0x9d, 0x9f..0xa2` | `4` | Minimal 64-bit signed arithmetic & logic |
| `OP_BLAKE3`, `OP_SHA256`, `OP_HASH160` | `0xa6, 0xa8, 0xa9` | `20` | Cryptographic hashing |
| `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` | `0xac, 0xad` | `500` | Strict Ed25519 signature check over `SigHash` |
| `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY` | `0xae, 0xaf` | `500 * max(1, n)` | Ordered `m-of-n` threshold signature check |
| `OP_CLTV`, `OP_CSV` | `0xb1, 0xb2` | `5` | Absolute & relative timelocks |
| `OP_INPUT_INDEX`, `OP_INPUT_COUNT`, `OP_TX_VERSION`, `OP_TX_LOCKTIME` | `0xbc..0xbf` | `10` | Transaction metadata introspection |
| `OP_INPUT_VALUE`, `OP_OUTPUT_VALUE`, `OP_OUTPUT_COUNT`, `OP_OUTPUT_ASSET_COUNT`, `OP_OUTPUT_ASSET_ID`, `OP_OUTPUT_ASSET_AMOUNT` | `0xc0, 0xc1, 0xc4, 0xc6..0xc8` | `10` | Value & native asset introspection |
| `OP_OUTPUT_SCRIPT_HASH`, `OP_ACTIVE_BYTECODE`, `OP_INPUT_SCRIPT_HASH` | `0xc2, 0xc3, 0xc5` | `15` | Covenant script preservation checks |

## 4. Standard Covenant Templates

1. **`PlotPoolNFT` (NIP-002 Pooling):** Singleton state-carrying UTXO holding `(pool_nft_asset_id, amount = 1)` with `datum_hash` pointing to the active solo/pool payout commitment. The covenant enforces:
   - `OP_INPUT_INDEX OP_INPUT_SCRIPT_HASH OP_0 OP_OUTPUT_SCRIPT_HASH OP_EQUALVERIFY` (covenant continuity on output `0`),
   - `OP_0 OP_0 OP_OUTPUT_ASSET_ID <pool_nft_asset_id> OP_EQUALVERIFY` and `OP_0 OP_0 OP_OUTPUT_ASSET_AMOUNT OP_1 OP_NUMEQUALVERIFY` (singleton NFT preservation),
   - `<farmer_owner_pubkey> OP_CHECKSIG` (owner authorization to switch `datum_hash` without re-plotting).
2. **Time-Delayed Vault:** Requires hot-key + relative timelock (`OP_CSV`) for normal withdrawal while allowing immediate cold-key clawback.
3. **HTLC Atomic Swap:** Hashlock (`OP_BLAKE3`) + absolute timelock (`OP_CLTV`) for trustless cross-chain swaps and payment channels.
