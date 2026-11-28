//! Domain-separated BLAKE3 Merkle tree and inclusion proofs (NIP-001).

use nexari_primitives::{Hash256, HashDomain};
use serde::{Deserialize, Serialize};

fn leaf_hash(item: &Hash256) -> Hash256 {
    Hash256::domain_hash(HashDomain::MerkleLeaf, item.as_bytes())
}

fn node_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut payload = [0u8; 64];
    payload[..32].copy_from_slice(left.as_bytes());
    payload[32..].copy_from_slice(right.as_bytes());
    Hash256::domain_hash(HashDomain::MerkleNode, &payload)
}

/// Binary Merkle inclusion proof from leaf to root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Zero-based index of the proven leaf.
    pub leaf_index: usize,
    /// Sibling hashes bottom-up paired with `sibling_is_right`.
    pub siblings: Vec<(Hash256, bool)>,
}

/// Computes the domain-separated Merkle root for `leaves` (`Hash256::ZERO` if empty).
pub fn merkle_root(leaves: &[Hash256]) -> Hash256 {
    if leaves.is_empty() {
        return Hash256::ZERO;
    }
    let mut layer: Vec<Hash256> = leaves.iter().map(leaf_hash).collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(left);
            next.push(node_hash(left, right));
        }
        layer = next;
    }
    layer[0]
}

/// Generates a Merkle inclusion proof for the leaf at `index`.
pub fn generate_proof(leaves: &[Hash256], index: usize) -> Option<MerkleProof> {
    if index >= leaves.len() {
        return None;
    }
    let mut layer: Vec<Hash256> = leaves.iter().map(leaf_hash).collect();
    let mut cur_idx = index;
    let mut siblings = Vec::new();

    while layer.len() > 1 {
        let sibling_idx = if cur_idx.is_multiple_of(2) {
            if cur_idx + 1 < layer.len() {
                cur_idx + 1
            } else {
                cur_idx
            }
        } else {
            cur_idx - 1
        };
        let sibling_is_right = cur_idx.is_multiple_of(2);
        siblings.push((layer[sibling_idx], sibling_is_right));

        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(left);
            next.push(node_hash(left, right));
        }
        layer = next;
        cur_idx /= 2;
    }

    Some(MerkleProof {
        leaf_index: index,
        siblings,
    })
}

/// Verifies a Merkle inclusion proof for raw `leaf` against `expected_root`.
pub fn verify_proof(leaf: Hash256, proof: &MerkleProof, expected_root: Hash256) -> bool {
    let mut cur = leaf_hash(&leaf);
    for (sibling, sibling_is_right) in &proof.siblings {
        cur = if *sibling_is_right {
            node_hash(&cur, sibling)
        } else {
            node_hash(sibling, &cur)
        };
    }
    cur == expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_and_proof_all_sizes() {
        assert_eq!(merkle_root(&[]), Hash256::ZERO);
        for count in 1..=11 {
            let leaves: Vec<Hash256> = (0..count)
                .map(|i| Hash256::domain_hash(HashDomain::TxId, &[u8::try_from(i).unwrap()]))
                .collect();
            let root = merkle_root(&leaves);
            for (idx, leaf) in leaves.iter().enumerate() {
                let proof = generate_proof(&leaves, idx).unwrap();
                assert!(verify_proof(*leaf, &proof, root));
                let wrong = Hash256::from_bytes([0xFF; 32]);
                assert!(!verify_proof(wrong, &proof, root));
            }
        }
    }
}
