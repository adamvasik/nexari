//! Peer reputation tracking and ban-threshold scoring (NIP-005).

use libp2p::PeerId;
use std::collections::HashMap;

/// Cumulative penalty threshold at which a misbehaving peer is banned.
pub const BAN_THRESHOLD: i32 = -100;

/// Tracks signed peer reputation scores and flags peers below [`BAN_THRESHOLD`].
#[derive(Debug, Default, Clone)]
pub struct PeerScorer {
    scores: HashMap<PeerId, i32>,
}

impl PeerScorer {
    /// Creates an empty [`PeerScorer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current score for `peer` (`0` if unseen).
    #[must_use]
    pub fn score(&self, peer: &PeerId) -> i32 {
        self.scores.get(peer).copied().unwrap_or(0)
    }

    /// Returns `true` if `peer` has crossed [`BAN_THRESHOLD`].
    #[must_use]
    pub fn is_banned(&self, peer: &PeerId) -> bool {
        self.score(peer) <= BAN_THRESHOLD
    }

    /// Applies `delta` to `peer`'s score and returns `(new_score, is_now_banned)`.
    pub fn record(&mut self, peer: PeerId, delta: i32) -> (i32, bool) {
        let entry = self.scores.entry(peer).or_insert(0);
        *entry = entry.saturating_add(delta).clamp(-1_000, 1_000);
        (*entry, *entry <= BAN_THRESHOLD)
    }
}
