//! Append-only Merkle Mountain Range (`MMR`) accumulator and compact inclusion proofs.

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

fn bag_right_to_left(peaks: &[Hash256]) -> Option<Hash256> {
    let mut iter = peaks.iter().rev();
    let mut acc = *iter.next()?;
    for left in iter {
        acc = node_hash(left, &acc);
    }
    Some(acc)
}

#[derive(Debug, Clone)]
struct MmrNode {
    hash: Hash256,
    parent: Option<(usize, bool)>,
}

/// Compact Merkle Mountain Range inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrProof {
    /// Zero-based leaf index.
    pub leaf_index: usize,
    /// Sibling hashes within the leaf's mountain (`(sibling_hash, sibling_is_right)`).
    pub mountain_siblings: Vec<(Hash256, bool)>,
    /// Peaks strictly to the left of the leaf's mountain (highest to lowest).
    pub left_peaks: Vec<Hash256>,
    /// Pre-bagged hash of all peaks strictly to the right of the leaf's mountain.
    pub right_bag: Option<Hash256>,
}

/// In-memory append-only Merkle Mountain Range (`MMR`).
#[derive(Debug, Clone, Default)]
pub struct Mmr {
    nodes: Vec<MmrNode>,
    leaf_positions: Vec<usize>,
    peaks: Vec<(usize, u32)>,
}

impl Mmr {
    /// Creates an empty [`Mmr`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `leaf` and returns its zero-based leaf index.
    pub fn append(&mut self, leaf: Hash256) -> usize {
        let leaf_index = self.leaf_positions.len();
        let leaf_node_idx = self.nodes.len();
        self.nodes.push(MmrNode {
            hash: leaf_hash(&leaf),
            parent: None,
        });
        self.leaf_positions.push(leaf_node_idx);
        self.peaks.push((leaf_node_idx, 0));

        while self.peaks.len() >= 2 {
            let n = self.peaks.len();
            if self.peaks[n - 1].1 != self.peaks[n - 2].1 {
                break;
            }
            let (right_idx, height) = self.peaks.pop().expect("len >= 2");
            let (left_idx, _) = self.peaks.pop().expect("len >= 2");
            let parent_hash = node_hash(&self.nodes[left_idx].hash, &self.nodes[right_idx].hash);
            let parent_idx = self.nodes.len();
            self.nodes.push(MmrNode {
                hash: parent_hash,
                parent: None,
            });
            self.nodes[left_idx].parent = Some((parent_idx, true));
            self.nodes[right_idx].parent = Some((parent_idx, false));
            self.peaks.push((parent_idx, height + 1));
        }

        leaf_index
    }

    /// Returns the number of appended leaves.
    pub fn leaf_count(&self) -> usize {
        self.leaf_positions.len()
    }

    /// Returns the current mountain peak hashes from left to right.
    pub fn peaks(&self) -> Vec<Hash256> {
        self.peaks
            .iter()
            .map(|(idx, _)| self.nodes[*idx].hash)
            .collect()
    }

    /// Computes the bagged MMR root (`Hash256::ZERO` if empty).
    pub fn root(&self) -> Hash256 {
        let peak_hashes = self.peaks();
        bag_right_to_left(&peak_hashes).unwrap_or(Hash256::ZERO)
    }

    /// Builds an inclusion proof for `leaf_index` against the current root.
    pub fn proof(&self, leaf_index: usize) -> Option<MmrProof> {
        let mut cur_idx = *self.leaf_positions.get(leaf_index)?;
        let mut mountain_siblings = Vec::new();

        while let Some((parent_idx, cur_is_left)) = self.nodes[cur_idx].parent {
            let sibling_idx = self.find_sibling(parent_idx, cur_idx)?;
            mountain_siblings.push((self.nodes[sibling_idx].hash, cur_is_left));
            cur_idx = parent_idx;
        }

        let peak_pos = self.peaks.iter().position(|(idx, _)| *idx == cur_idx)?;
        let peak_hashes = self.peaks();
        let left_peaks = peak_hashes[..peak_pos].to_vec();
        let right_bag = bag_right_to_left(&peak_hashes[peak_pos + 1..]);

        Some(MmrProof {
            leaf_index,
            mountain_siblings,
            left_peaks,
            right_bag,
        })
    }

    fn find_sibling(&self, parent_idx: usize, child_idx: usize) -> Option<usize> {
        self.nodes
            .iter()
            .enumerate()
            .find(|(idx, node)| {
                *idx != child_idx && node.parent.is_some_and(|(p, _)| p == parent_idx)
            })
            .map(|(idx, _)| idx)
    }
}

/// Verifies an [`MmrProof`] for raw `leaf` against `expected_root`.
pub fn verify_mmr_proof(leaf: Hash256, proof: &MmrProof, expected_root: Hash256) -> bool {
    let mut cur = leaf_hash(&leaf);
    for (sibling, sibling_is_right) in &proof.mountain_siblings {
        cur = if *sibling_is_right {
            node_hash(&cur, sibling)
        } else {
            node_hash(sibling, &cur)
        };
    }
    if let Some(right_bag) = &proof.right_bag {
        cur = node_hash(&cur, right_bag);
    }
    for left in proof.left_peaks.iter().rev() {
        cur = node_hash(left, &cur);
    }
    cur == expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmr_append_and_verify_all_peaks() {
        let mut mmr = Mmr::new();
        assert_eq!(mmr.root(), Hash256::ZERO);

        let mut leaves = Vec::new();
        for i in 0..15u8 {
            let leaf = Hash256::domain_hash(HashDomain::TxId, &[i]);
            let idx = mmr.append(leaf);
            assert_eq!(idx, usize::from(i));
            leaves.push(leaf);

            let root = mmr.root();
            for (j, item) in leaves.iter().enumerate() {
                let proof = mmr.proof(j).unwrap();
                assert!(
                    verify_mmr_proof(*item, &proof, root),
                    "failed at count={} idx={j}",
                    leaves.len()
                );
                let wrong = Hash256::from_bytes([0xAA; 32]);
                assert!(!verify_mmr_proof(wrong, &proof, root));
            }
        }
    }
}
