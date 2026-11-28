# NIP-003: eUTXO Transactions, Witness Separation & Native Assets

- **Status:** Draft
- **Author:** Nexari Contributors
- **Requires:** NIP-001

## 1. Overview

Nexari v2 adopts an extended Unspent Transaction Output (**eUTXO**) model with SegWit-style witness separation and first-class native assets.

## 2. Transaction Structure

```text
Transaction {
    version: u32,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    lock_time: u32,
    witnesses: Vec<Witness>,
}
```

### 2.1 `TxIn` & `OutPoint`
```text
OutPoint {
    txid: Hash256,   // Hash256::ZERO for coinbase
    vout: u32,       // u32::MAX for coinbase
}

TxIn {
    prevout: OutPoint,
    sequence: u32,
}
```

### 2.2 `TxOut` & Native Assets
```text
AssetAmount {
    asset_id: AssetId, // Hash256 derived from minting policy
    amount: u64,
}

TxOut {
    value: Amount,                 // Native NEX in nexa
    script_commitment: Hash256,    // Taproot/MAST or script hash
    assets: Vec<AssetAmount>,      // Optional native tokens/NFTs
    datum_hash: Option<Hash256>,   // Optional state commitment
}
```

### 2.3 Witness Separation (`TxId` vs `WTxId`)
- **`TxId`**: `BLAKE3("nexari.txid.v1" || encode(version, inputs, outputs, lock_time))` — excludes `witnesses`, eliminating transaction malleability.
- **`WTxId`**: `BLAKE3("nexari.wtxid.v1" || encode(version, inputs, outputs, lock_time, witnesses))` — commits to witness data for block witness Merkle commitments and relay deduplication.

## 3. Value & Asset Conservation

For every non-coinbase transaction:
1. All referenced `OutPoint`s MUST exist in the current UTXO set and MUST NOT be spent twice.
2. $\sum \text{input.value} \ge \sum \text{output.value}$, where the difference is the miner/farmer transaction fee.
3. For every `AssetId` present in inputs or outputs, unless authorized by a valid minting/burning policy script in the same transaction, $\sum \text{input.asset[id]} == \sum \text{output.asset[id]}$.

## 4. Bech32m Address Encoding

Human-readable addresses use **Bech32m** (BIP-350) encoding with network-specific HRPs:
- `mainnet`: `nex1...`
- `testnet`: `tnex1...`
- `devnet`: `dnex1...`
- `regtest`: `rnex1...`
