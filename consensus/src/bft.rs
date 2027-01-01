//! Two-round leader-based BFT for shared objects with unpredictable, weight-proportional
//! leader sampling and safe view changes (§6).
//!
//! Round 1: `Notarize` (> 2/3 bonded weight after DAS sampling & inclusion-list check).
//! Round 2: `Finalize` (> 2/3 bonded weight).
//! Two conflicting finalized blocks require `> 1/3` weight to equivocate (burned via `slashing`).

use std::collections::BTreeSet;

use mote_kernel::hash::{domain_hash, Digest};
use mote_kernel::proof::{
    checked_total_weight, committee_root, gt_two_thirds, BftPhase, CommitteeMember, FinalityCert,
};
use mote_kernel::slh_dsa::{verify_slh, SlhKeypair, SlhSignature};

/// Unpredictable, weight-proportional leader sampling seeded by `epoch_rand` (§6).
pub fn select_leader(
    epoch_rand: &Digest,
    height: u64,
    view: u64,
    committee: &[CommitteeMember],
) -> Option<Digest> {
    let mut active: Vec<&CommitteeMember> = committee.iter().filter(|m| m.weight > 0).collect();
    active.sort_by_key(|m| m.id);
    let total = checked_total_weight(committee)?;
    if total == 0 {
        return None;
    }
    let h = domain_hash(
        b"MOTE:V3:LEADER_SAMPLE",
        &[epoch_rand.as_bytes(), &height.to_le_bytes(), &view.to_le_bytes()],
    );
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&h.0[..16]);
    let target = u128::from_le_bytes(raw) % total;
    let mut acc = 0u128;
    for m in active {
        acc = acc.checked_add(m.weight)?;
        if target < acc {
            return Some(m.id);
        }
    }
    None
}

/// Canonical signing message for a leader block proposal.
pub fn proposal_sign_message(
    chain_id_hash: &Digest,
    height: u64,
    view: u64,
    block_hash: &Digest,
    state_root: &Digest,
) -> Digest {
    domain_hash(
        b"MOTE:V3:PROPOSAL",
        &[
            chain_id_hash.as_bytes(),
            &height.to_le_bytes(),
            &view.to_le_bytes(),
            block_hash.as_bytes(),
            state_root.as_bytes(),
        ],
    )
}

/// Canonical signing message for a view-change timeout vote.
pub fn timeout_sign_message(chain_id_hash: &Digest, height: u64, view: u64) -> Digest {
    domain_hash(
        b"MOTE:V3:TIMEOUT",
        &[
            chain_id_hash.as_bytes(),
            &height.to_le_bytes(),
            &view.to_le_bytes(),
        ],
    )
}

/// Quorum certificate proving `> 2/3` timed out at `(height, view)` and authorizing `view + 1`.
#[derive(Clone, Debug)]
pub struct TimeoutCert {
    /// Chain ID digest.
    pub chain_id_hash: Digest,
    /// Height where timeout occurred.
    pub height: u64,
    /// View that timed out.
    pub view: u64,
    /// Validator timeout signatures.
    pub votes: Vec<(Digest, SlhSignature)>,
}

impl TimeoutCert {
    /// Verifies uniqueness, committee membership, signatures, and strict `> 2/3` weight.
    pub fn verify(&self, expected_chain_id: &Digest, committee: &[CommitteeMember]) -> bool {
        if &self.chain_id_hash != expected_chain_id {
            return false;
        }
        let Some(total) = checked_total_weight(committee) else {
            return false;
        };
        let msg = timeout_sign_message(expected_chain_id, self.height, self.view);
        let mut seen = BTreeSet::new();
        let mut signed = 0u128;
        for (vid, sig) in &self.votes {
            if !seen.insert(*vid) {
                return false;
            }
            let Some(m) = committee.iter().find(|m| m.id == *vid && m.weight > 0) else {
                return false;
            };
            if verify_slh(&m.public_key, msg.as_bytes(), sig).is_err() {
                return false;
            }
            let Some(next) = signed.checked_add(m.weight) else {
                return false;
            };
            signed = next;
        }
        gt_two_thirds(signed, total)
    }
}

/// Helper building a two-round [`FinalityCert`] from validator keypairs (used in tests & devnet).
#[allow(clippy::too_many_arguments)]
pub fn run_bft_round(
    chain_id_hash: &Digest,
    height: u64,
    view: u64,
    phase: BftPhase,
    block_hash: Digest,
    state_root: Digest,
    committee: &[CommitteeMember],
    signers: &[&SlhKeypair],
) -> FinalityCert {
    let msg = mote_kernel::proof::bft_vote_message(
        chain_id_hash,
        height,
        view,
        phase,
        &block_hash,
        &state_root,
    );
    let mut votes = Vec::new();
    let mut signed_weight = 0u128;
    for kp in signers {
        let id = kp.key_hash();
        if let Some(m) = committee.iter().find(|c| c.id == id && c.weight > 0) {
            votes.push((id, kp.sign(msg.as_bytes())));
            signed_weight = signed_weight.saturating_add(m.weight);
        }
    }
    let total_weight = checked_total_weight(committee).unwrap_or(0);
    FinalityCert {
        chain_id_hash: *chain_id_hash,
        height,
        view,
        phase,
        block_hash,
        state_root,
        committee_root: committee_root(committee),
        votes,
        total_weight,
        signed_weight,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::chain_id_hash;

    #[test]
    fn leader_sampling_is_weight_proportional_and_timeout_cert_verifies() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let kps: Vec<SlhKeypair> = (0..3).map(|i| SlhKeypair::from_seed([i + 50; 32])).collect();
        let committee = vec![
            CommitteeMember { id: kps[0].key_hash(), public_key: kps[0].public_key(), weight: 900 },
            CommitteeMember { id: kps[1].key_hash(), public_key: kps[1].public_key(), weight: 50 },
            CommitteeMember { id: kps[2].key_hash(), public_key: kps[2].public_key(), weight: 50 },
        ];
        let rand = domain_hash(b"EPOCH_RAND", &[b"0"]);
        let mut heavy_wins = 0usize;
        for h in 0..50u64 {
            if select_leader(&rand, h, 0, &committee) == Some(committee[0].id) {
                heavy_wins += 1;
            }
        }
        assert!(heavy_wins >= 30, "expected ~90% heavy wins, got {heavy_wins}/50");

        let tmsg = timeout_sign_message(&cid, 1, 0);
        let tc = TimeoutCert {
            chain_id_hash: cid,
            height: 1,
            view: 0,
            votes: vec![(committee[0].id, kps[0].sign(tmsg.as_bytes()))],
        };
        assert!(tc.verify(&cid, &committee));
        let weak_tc = TimeoutCert { votes: vec![(committee[1].id, kps[1].sign(tmsg.as_bytes()))], ..tc };
        assert!(!weak_tc.verify(&cid, &committee));
    }
}
