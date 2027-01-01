//! Fork-choice enforced inclusion lists (FOCIL-style, EIP-7805) (§7.4).
//!
//! Mote v0.3 does **not** slash automatically for omission. Instead, randomly sampled
//! committees (weighted by slashable bond) publish signed inclusion lists covering
//! pending shared transactions and fast-path spends. Honest validators vote only for
//! blocks that honor valid inclusion lists they saw in time.

use std::collections::BTreeSet;

use mote_kernel::hash::{domain_hash, Digest};
use mote_kernel::proof::{checked_total_weight, CommitteeMember};
use mote_kernel::slh_dsa::{verify_slh, SlhKeypair, SlhSignature};

/// Canonical signing message for an inclusion list bound to `chain_id_hash`, `height`, `author`, and `entries`.
pub fn inclusion_list_sign_message(
    chain_id_hash: &Digest,
    height: u64,
    author: &Digest,
    entries: &[Digest],
) -> Digest {
    let h = height.to_le_bytes();
    let count = (entries.len() as u32).to_le_bytes();
    let mut refs: Vec<&[u8]> = Vec::with_capacity(entries.len() + 4);
    refs.push(chain_id_hash.as_bytes());
    refs.push(&h);
    refs.push(author.as_bytes());
    refs.push(&count);
    for e in entries {
        refs.push(e.as_bytes());
    }
    domain_hash(b"MOTE:V3:INCLUSION_LIST", &refs)
}

/// Signed inclusion list published by a randomly sampled committee member for `height`.
#[derive(Clone, Debug)]
pub struct InclusionList {
    /// Target chain ID digest.
    pub chain_id_hash: Digest,
    /// Target block height.
    pub height: u64,
    /// Committee member that published this list.
    pub author: Digest,
    /// Pending shared tx IDs or fast-path certificate digests observed in time.
    pub entries: Vec<Digest>,
    /// Author's stateless SLH-DSA signature over [`inclusion_list_sign_message`].
    pub signature: SlhSignature,
}

impl InclusionList {
    /// Constructs and signs an inclusion list.
    pub fn signed(
        chain_id_hash: Digest,
        height: u64,
        entries: Vec<Digest>,
        signer: &SlhKeypair,
    ) -> Self {
        let author = signer.key_hash();
        let msg = inclusion_list_sign_message(&chain_id_hash, height, &author, &entries);
        Self {
            chain_id_hash,
            height,
            author,
            entries,
            signature: signer.sign(msg.as_bytes()),
        }
    }

    /// Deterministic commitment digest over this inclusion list.
    pub fn digest(&self) -> Digest {
        inclusion_list_sign_message(&self.chain_id_hash, self.height, &self.author, &self.entries)
    }

    /// Verifies that the author is a bonded committee member and the SLH-DSA signature is valid.
    pub fn verify(&self, expected_chain_id: &Digest, committee: &[CommitteeMember]) -> bool {
        if &self.chain_id_hash != expected_chain_id {
            return false;
        }
        let Some(member) = committee.iter().find(|m| m.id == self.author && m.weight > 0) else {
            return false;
        };
        let msg = inclusion_list_sign_message(expected_chain_id, self.height, &self.author, &self.entries);
        verify_slh(&member.public_key, msg.as_bytes(), &self.signature).is_ok()
    }
}

/// Deterministically samples up to `committee_size` distinct inclusion-list authors
/// **proportional to bonded weight** (sorted by `id` for order independence).
pub fn sample_il_committee(
    epoch_rand: &Digest,
    height: u64,
    validators: &[CommitteeMember],
    committee_size: usize,
) -> Vec<Digest> {
    let mut eligible: Vec<&CommitteeMember> = validators.iter().filter(|m| m.weight > 0).collect();
    eligible.sort_by_key(|m| m.id);
    if eligible.is_empty() || committee_size == 0 {
        return Vec::new();
    }
    let Some(total_weight) = checked_total_weight(validators) else {
        return Vec::new();
    };
    if total_weight == 0 {
        return Vec::new();
    }
    let target = committee_size.min(eligible.len());
    let mut chosen = Vec::with_capacity(target);
    let mut remaining_weight = total_weight;
    let mut ctr: u64 = 0;
    while chosen.len() < target && remaining_weight > 0 {
        let h = domain_hash(
            b"MOTE:V3:IL_SAMPLE",
            &[epoch_rand.as_bytes(), &height.to_le_bytes(), &ctr.to_le_bytes()],
        );
        let mut b = [0u8; 16];
        b.copy_from_slice(&h.0[..16]);
        let pick = u128::from_le_bytes(b) % remaining_weight;
        let mut acc = 0u128;
        for m in &eligible {
            if chosen.contains(&m.id) {
                continue;
            }
            acc = acc.saturating_add(m.weight);
            if pick < acc {
                chosen.push(m.id);
                remaining_weight = remaining_weight.saturating_sub(m.weight);
                break;
            }
        }
        ctr = ctr.wrapping_add(1);
    }
    chosen
}

/// Returns `true` if `block_tx_ids` satisfies every observed valid inclusion list entry
/// (or stopped only because the block reached `max_block_txs`).
pub fn block_honors_inclusion_lists(
    observed_lists: &[InclusionList],
    expected_chain_id: &Digest,
    expected_height: u64,
    committee: &[CommitteeMember],
    authorized_authors: &[Digest],
    block_tx_ids: &BTreeSet<Digest>,
    max_block_txs: usize,
) -> bool {
    if block_tx_ids.len() >= max_block_txs {
        return true;
    }
    for list in observed_lists {
        if list.height != expected_height
            || !authorized_authors.contains(&list.author)
            || !list.verify(expected_chain_id, committee)
        {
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

/// Computes the combined root over observed inclusion lists for the block header.
pub fn inclusion_lists_root(lists: &[InclusionList]) -> Digest {
    let digests: Vec<Digest> = lists.iter().map(InclusionList::digest).collect();
    let refs: Vec<&[u8]> = digests.iter().map(|d| d.as_bytes().as_slice()).collect();
    domain_hash(b"MOTE:V3:IL_ROOT", &refs)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::chain_id_hash;

    #[test]
    fn signed_inclusion_list_and_weight_proportional_order_independent_sampling() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let kps: Vec<SlhKeypair> = (0..4).map(|i| SlhKeypair::from_seed([i + 20; 32])).collect();
        let vals: Vec<CommitteeMember> = vec![
            CommitteeMember { id: kps[0].key_hash(), public_key: kps[0].public_key(), weight: 900 },
            CommitteeMember { id: kps[1].key_hash(), public_key: kps[1].public_key(), weight: 40 },
            CommitteeMember { id: kps[2].key_hash(), public_key: kps[2].public_key(), weight: 30 },
            CommitteeMember { id: kps[3].key_hash(), public_key: kps[3].public_key(), weight: 30 },
        ];
        let mut vals_rev = vals.clone();
        vals_rev.reverse();
        let rand = domain_hash(b"RAND", &[b"epoch-0"]);
        assert_eq!(sample_il_committee(&rand, 5, &vals, 2), sample_il_committee(&rand, 5, &vals_rev, 2));

        let authors = sample_il_committee(&rand, 5, &vals, 2);
        let author_kp = kps.iter().find(|k| k.key_hash() == authors[0]).unwrap();
        let tx_a = domain_hash(b"TX", &[b"a"]);
        let tx_b = domain_hash(b"TX", &[b"b"]);
        let list = InclusionList::signed(cid, 5, vec![tx_a, tx_b], author_kp);
        assert!(list.verify(&cid, &vals));

        let mut bad_list = list.clone();
        bad_list.entries.push(domain_hash(b"TX", &[b"evil"]));
        assert!(!bad_list.verify(&cid, &vals));

        let mut incomplete = BTreeSet::new();
        incomplete.insert(tx_a);
        assert!(!block_honors_inclusion_lists(
            std::slice::from_ref(&list), &cid, 5, &vals, &authors, &incomplete, 10
        ));
        let mut complete = incomplete.clone();
        complete.insert(tx_b);
        assert!(block_honors_inclusion_lists(
            std::slice::from_ref(&list), &cid, 5, &vals, &authors, &complete, 10
        ));
        // Forged inclusion list is ignored by honest validator.
        assert!(block_honors_inclusion_lists(
            std::slice::from_ref(&bad_list), &cid, 5, &vals, &authors, &incomplete, 10
        ));
    }
}
