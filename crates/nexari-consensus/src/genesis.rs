//! Deterministic genesis block builder for every Nexari network preset.

use nexari_crypto::{ClassGroupVdf, SecretKey, VdfVerifier, merkle_root};
use nexari_poc::{PlotId, derive_generation_signature, extract_scoop, generate_nonce, scoop_index};
use nexari_primitives::{
    Block, BlockHeader, Hash256, HashDomain, NetworkParams, Transaction, TxOut, VdfProofPayload,
};

use crate::emission::block_subsidy;

/// Fixed UNIX epoch timestamp (`2025-01-01T00:00:00Z`) for Nexari v2 genesis blocks.
pub const GENESIS_TIMESTAMP: u64 = 1_735_689_600;

/// Constructs the canonical deterministic genesis [`Block`] for `params`.
#[must_use]
pub fn build_network_genesis(params: &NetworkParams) -> Block {
    let key_label = format!("nexari-v2-genesis-key-{}", params.network);
    let key_seed = Hash256::domain_hash(HashDomain::BlockHeader, key_label.as_bytes());
    let sk = SecretKey::from_bytes(key_seed.0);
    let plot_pubkey = sk.public_key().0;
    let plot_id = PlotId::derive(&plot_pubkey, &Hash256::ZERO).0;

    let challenge_label = format!("nexari-v2-genesis-challenge-{}", params.network);
    let genesis_seed = Hash256::domain_hash(HashDomain::PocChallenge, challenge_label.as_bytes());
    let generation_signature = derive_generation_signature(&genesis_seed.0, 0);

    let s_idx = scoop_index(&generation_signature);
    let nonce_bytes = generate_nonce(PlotId(plot_id), 0);
    let scoop = extract_scoop(&nonce_bytes, s_idx).expect("valid scoop index");

    let vdf = ClassGroupVdf::for_network(params.network);
    let vdf_res = vdf.prove(&generation_signature, 1);
    debug_assert!(
        vdf.verify_proof(&generation_signature, &vdf_res.output, &vdf_res.proof, 1)
            .is_ok()
    );

    let burn_commitment = Hash256::domain_hash(HashDomain::BlockHeader, b"nexari-v2-genesis-burn");
    let coinbase = Transaction::new_coinbase(
        0,
        vec![TxOut {
            value: block_subsidy(0, params),
            script_commitment: burn_commitment,
            assets: Vec::new(),
            datum_hash: None,
        }],
    );

    let tx_merkle_root = merkle_root(&[coinbase.txid()]);
    let witness_merkle_root = merkle_root(&[coinbase.wtxid()]);

    let mut header = BlockHeader {
        version: 1,
        height: 0,
        timestamp: GENESIS_TIMESTAMP,
        prev_block_hash: Hash256::ZERO,
        tx_merkle_root,
        witness_merkle_root,
        utxo_commitment: Hash256::ZERO,
        base_target: nexari_poc::INITIAL_BASE_TARGET,
        generation_signature,
        plot_id,
        plot_pubkey,
        nonce: 0,
        scoop,
        commitment_bps: 10_000,
        vdf: VdfProofPayload {
            output: vdf_res.output,
            proof: vdf_res.proof,
            iterations: 1,
        },
        signature: [0u8; 64],
    };
    let sig = sk.sign(&header.signing_hash());
    header.signature = sig.0;

    Block {
        header,
        transactions: vec![coinbase],
    }
}

#[cfg(test)]
mod tests {
    use super::build_network_genesis;
    use crate::{BlockAcceptStatus, ChainConfig, ChainManager};
    use nexari_primitives::Network;
    use nexari_storage::{ChainStore, RedbStore};

    #[test]
    fn genesis_is_deterministic_and_accepted_by_chain_manager() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Devnet,
            Network::Regtest,
        ] {
            let params = network.params();
            let g1 = build_network_genesis(&params);
            let g2 = build_network_genesis(&params);
            assert_eq!(g1.hash(), g2.hash());
            assert_eq!(g1.header.height, 0);

            let store = RedbStore::in_memory().expect("in-memory store");
            let chain = ChainManager::new(store, ChainConfig::new(params));
            let status = chain.process_block(g1.clone()).expect("genesis accepted");
            assert_eq!(status, BlockAcceptStatus::ConnectedToTip);
            assert_eq!(chain.store().tip().expect("tip"), Some((0, g1.hash())));
        }
    }
}
