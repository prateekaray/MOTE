//! Fork-choice enforced inclusion lists (FOCIL-style, EIP-7805) (§7.4).
//!
//! Mote v0.3 does **not** slash automatically for omission. Instead, randomly sampled
//! committees publish inclusion lists covering pending shared transactions and fast-path
//! spends. Honest validators vote only for blocks that honor the lists they saw in time.

use std::collections::BTreeSet;

use mote_kernel::hash::{domain_hash, Digest};
use mote_kernel::proof::CommitteeMember;

/// Inclusion list published by a randomly sampled committee member for `height`.
#[derive(Clone, Debug)]
pub struct InclusionList {
    /// Target block height.
    pub height: u64,
    /// Committee member that published this list.
    pub author: Digest,
    /// Pending shared tx IDs or fast-path certificate digests observed in time.
    pub entries: Vec<Digest>,
}

impl InclusionList {
    /// Deterministic commitment digest over this inclusion list.
    pub fn digest(&self) -> Digest {
        let mut refs: Vec<&[u8]> = Vec::with_capacity(self.entries.len() + 2);
        let h = self.height.to_le_bytes();
        refs.push(&h);
        refs.push(self.author.as_bytes());
        for e in &self.entries {
            refs.push(e.as_bytes());
        }
        domain_hash(b"MOTE:V3:INCLUSION_LIST", &refs)
    }
}

/// Deterministically samples `committee_size` distinct inclusion-list authors using
/// epoch randomness and `height`.
pub fn sample_il_committee(
    epoch_rand: &Digest,
    height: u64,
    validators: &[CommitteeMember],
    committee_size: usize,
) -> Vec<Digest> {
    let eligible: Vec<&CommitteeMember> = validators.iter().filter(|m| m.weight > 0).collect();
    if eligible.is_empty() {
        return Vec::new();
    }
    let target = committee_size.min(eligible.len());
    let mut chosen = Vec::with_capacity(target);
    let mut ctr: u64 = 0;
    while chosen.len() < target {
        let h = domain_hash(
            b"MOTE:V3:IL_SAMPLE",
            &[epoch_rand.as_bytes(), &height.to_le_bytes(), &ctr.to_le_bytes()],
        );
        let mut b = [0u8; 8];
        b.copy_from_slice(&h.0[..8]);
        let idx = (u64::from_le_bytes(b) as usize) % eligible.len();
        let id = eligible[idx].id;
        if !chosen.contains(&id) {
            chosen.push(id);
        }
        ctr = ctr.wrapping_add(1);
    }
    chosen
}

/// Returns `true` if `block_tx_ids` satisfies every observed inclusion list entry
/// (or stopped only because the block reached `max_block_txs`).
pub fn block_honors_inclusion_lists(
    observed_lists: &[InclusionList],
    expected_height: u64,
    authorized_authors: &[Digest],
    block_tx_ids: &BTreeSet<Digest>,
    max_block_txs: usize,
) -> bool {
    if block_tx_ids.len() >= max_block_txs {
        return true;
    }
    for list in observed_lists {
        if list.height != expected_height || !authorized_authors.contains(&list.author) {
            continue;
        }
        for tx_id in &list.entries {
            if !block_tx_ids.contains(tx_id) {
                return false;
            }
        }
    }
    true
}

/// Computes the combined Merkle-like root over observed inclusion lists for the block header.
pub fn inclusion_lists_root(lists: &[InclusionList]) -> Digest {
    let digests: Vec<Digest> = lists.iter().map(InclusionList::digest).collect();
    let refs: Vec<&[u8]> = digests.iter().map(|d| d.as_bytes().as_slice()).collect();
    domain_hash(b"MOTE:V3:IL_ROOT", &refs)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::slh_dsa::SlhKeypair;

    #[test]
    fn validator_rejects_block_omitting_timely_inclusion_list_entry() {
        let kps: Vec<SlhKeypair> = (0..4).map(|i| SlhKeypair::from_seed([i + 20; 32])).collect();
        let vals: Vec<CommitteeMember> = kps
            .iter()
            .map(|k| CommitteeMember {
                id: k.key_hash(),
                public_key: k.public_key(),
                weight: 100,
            })
            .collect();
        let rand = domain_hash(b"RAND", &[b"epoch-0"]);
        let authors = sample_il_committee(&rand, 5, &vals, 2);
        assert_eq!(authors.len(), 2);

        let tx_a = domain_hash(b"TX", &[b"a"]);
        let tx_b = domain_hash(b"TX", &[b"b"]);
        let list = InclusionList {
            height: 5,
            author: authors[0],
            entries: vec![tx_a, tx_b],
        };

        let mut incomplete = BTreeSet::new();
        incomplete.insert(tx_a);
        assert!(!block_honors_inclusion_lists(std::slice::from_ref(&list), 5, &authors, &incomplete, 10));

        let mut complete = incomplete.clone();
        complete.insert(tx_b);
        assert!(block_honors_inclusion_lists(std::slice::from_ref(&list), 5, &authors, &complete, 10));

        // Full block is exempt from omitting extra entries.
        assert!(block_honors_inclusion_lists(&[list], 5, &authors, &incomplete, 1));
    }
}
