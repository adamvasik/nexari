//! Taproot / MAST commitment and sorted Merkle script trees (NIP-004).

use crate::ed25519::PublicKeyBytes;
use nexari_primitives::codec::{CompactSize, Encode};
use nexari_primitives::{Hash256, HashDomain};
use serde::{Deserialize, Serialize};

/// Default `TapLeaf` version for `NexScript v1`.
pub const TAPLEAF_VERSION_V1: u8 = 0x01;

/// A single script branch inside a Taproot/MAST tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapLeaf {
    /// Leaf version (`TAPLEAF_VERSION_V1`).
    pub version: u8,
    /// Raw `NexScript` bytecode for this branch.
    pub script: Vec<u8>,
}

impl TapLeaf {
    /// Constructs a `v1` [`TapLeaf`] from raw bytecode.
    pub fn v1(script: Vec<u8>) -> Self {
        Self {
            version: TAPLEAF_VERSION_V1,
            script,
        }
    }

    /// Computes `BLAKE3("nexari.merkle.leaf.v1" || version || CompactSize(len) || script)`.
    pub fn leaf_hash(&self) -> Hash256 {
        let mut payload = Vec::with_capacity(1 + 9 + self.script.len());
        payload.push(self.version);
        payload.extend_from_slice(&CompactSize(self.script.len() as u64).encode_to_vec());
        payload.extend_from_slice(&self.script);
        Hash256::domain_hash(HashDomain::MerkleLeaf, &payload)
    }
}

/// Computes a sorted MAST branch hash `BLAKE3("nexari.merkle.node.v1" || min(a,b) || max(a,b))`.
pub fn tap_branch_hash(a: Hash256, b: Hash256) -> Hash256 {
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    let mut payload = [0u8; 64];
    payload[..32].copy_from_slice(left.as_bytes());
    payload[32..].copy_from_slice(right.as_bytes());
    Hash256::domain_hash(HashDomain::MerkleNode, &payload)
}

/// Computes the 32-byte output `script_commitment` binding an internal pubkey and optional MAST root.
pub fn compute_output_commitment(
    internal_pubkey: &PublicKeyBytes,
    merkle_root: Option<Hash256>,
) -> Hash256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nexari.taproot.commit.v1");
    hasher.update(&internal_pubkey.0);
    match merkle_root {
        None => {
            hasher.update(&[0u8]);
        }
        Some(root) => {
            hasher.update(&[1u8]);
            hasher.update(root.as_bytes());
        }
    }
    Hash256::from_bytes(*hasher.finalize().as_bytes())
}

/// Inclusion proof for spending a specific [`TapLeaf`] along the script path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapProof {
    /// The executed script leaf.
    pub leaf: TapLeaf,
    /// Bottom-up sorted sibling hashes leading to the MAST root.
    pub merkle_path: Vec<Hash256>,
}

impl TapProof {
    /// Recomputes the MAST root from `self.leaf` and `self.merkle_path`.
    pub fn compute_merkle_root(&self) -> Hash256 {
        let mut cur = self.leaf.leaf_hash();
        for sibling in &self.merkle_path {
            cur = tap_branch_hash(cur, *sibling);
        }
        cur
    }
}

/// Helper for constructing balanced MAST trees and extracting per-leaf [`TapProof`]s.
#[derive(Debug, Clone)]
pub struct TapTree;

impl TapTree {
    /// Builds a MAST tree from `leaves`, returning `(merkle_root, proofs_in_leaf_order)`.
    pub fn build(leaves: Vec<TapLeaf>) -> Option<(Hash256, Vec<TapProof>)> {
        if leaves.is_empty() {
            return None;
        }
        let mut nodes: Vec<(Hash256, Vec<usize>)> = leaves
            .iter()
            .enumerate()
            .map(|(i, leaf)| (leaf.leaf_hash(), vec![i]))
            .collect();
        let mut paths: Vec<Vec<Hash256>> = vec![Vec::new(); leaves.len()];

        while nodes.len() > 1 {
            let mut next = Vec::with_capacity(nodes.len().div_ceil(2));
            let mut i = 0;
            while i < nodes.len() {
                if i + 1 < nodes.len() {
                    let (h_left, ref idx_left) = nodes[i];
                    let (h_right, ref idx_right) = nodes[i + 1];
                    for &leaf_i in idx_left {
                        paths[leaf_i].push(h_right);
                    }
                    for &leaf_i in idx_right {
                        paths[leaf_i].push(h_left);
                    }
                    let mut combined = idx_left.clone();
                    combined.extend_from_slice(idx_right);
                    next.push((tap_branch_hash(h_left, h_right), combined));
                    i += 2;
                } else {
                    next.push(nodes[i].clone());
                    i += 1;
                }
            }
            nodes = next;
        }

        let root = nodes[0].0;
        let proofs = leaves
            .into_iter()
            .zip(paths)
            .map(|(leaf, merkle_path)| TapProof { leaf, merkle_path })
            .collect();
        Some((root, proofs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;

    #[test]
    fn tap_tree_multi_leaf_proofs_and_commitment() {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let leaves = vec![
            TapLeaf::v1(vec![0x51]),
            TapLeaf::v1(vec![0x52, 0x76]),
            TapLeaf::v1(vec![0x6a]),
            TapLeaf::v1(vec![0x00]),
            TapLeaf::v1(vec![0x61, 0x51]),
        ];

        let (root, proofs) = TapTree::build(leaves).unwrap();
        assert_eq!(proofs.len(), 5);
        for proof in &proofs {
            assert_eq!(proof.compute_merkle_root(), root);
        }

        let commit_key_only = compute_output_commitment(&pk, None);
        let commit_with_mast = compute_output_commitment(&pk, Some(root));
        assert_ne!(commit_key_only, commit_with_mast);
    }
}
