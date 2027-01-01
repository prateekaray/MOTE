//! Correlated equivocation slashing and inactivity leak (§7.3).
//!
//! **No automatic omission slashing (§7.4):** nobody can prove from a signed message
//! alone when a particular validator received it. Censorship resistance uses
//! FOCIL-style inclusion lists (`crate::inclusion_list`).

use crate::bonds::{compute_effective_weights, LpValuation, ValidatorBond, EVIDENCE_WINDOW_DAYS};
use mote_kernel::hash::Digest;
use mote_kernel::proof::{bft_vote_message, gt_two_thirds, BftPhase, CommitteeMember};
use mote_kernel::slh_dsa::{verify_slh, SlhSignature};

/// Summary of MOTE and LP shares permanently burned by a slash or inactivity leak.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct SlashSummary {
    /// MOTE permanently burned (operator first-loss burned before delegated/unbonding).
    pub mote_burned: u128,
    /// LP shares permanently burned (active burned before unbonding).
    pub lp_shares_burned: u128,
}

/// Proof that a validator signed two conflicting blocks at the same `(chain_id, height, view, phase)`.
#[derive(Clone, Debug)]
pub struct EquivocationProof {
    /// Chain ID digest.
    pub chain_id_hash: Digest,
    /// Offender validator ID.
    pub validator_id: Digest,
    /// Day index when the equivocating votes were cast.
    pub offense_day: u64,
    /// Height where conflict occurred.
    pub height: u64,
    /// View where conflict occurred.
    pub view: u64,
    /// BFT phase where conflict occurred.
    pub phase: BftPhase,
    /// First block hash signed.
    pub block_a: Digest,
    /// First post-block state root signed.
    pub state_a: Digest,
    /// Signature on block A.
    pub sig_a: SlhSignature,
    /// Second conflicting block hash signed.
    pub block_b: Digest,
    /// Second post-block state root signed.
    pub state_b: Digest,
    /// Signature on block B.
    pub sig_b: SlhSignature,
}

impl EquivocationProof {
    /// Verifies both signatures belong to an active (`weight > 0`) committee member,
    /// actually conflict, and fall within [`EVIDENCE_WINDOW_DAYS`] of `current_day`.
    pub fn verify(
        &self,
        expected_chain_id: &Digest,
        current_day: u64,
        committee: &[CommitteeMember],
    ) -> bool {
        if &self.chain_id_hash != expected_chain_id {
            return false;
        }
        if current_day < self.offense_day
            || current_day.saturating_sub(self.offense_day) > EVIDENCE_WINDOW_DAYS
        {
            return false;
        }
        if self.block_a == self.block_b && self.state_a == self.state_b {
            return false;
        }
        let Some(member) = committee.iter().find(|m| m.id == self.validator_id && m.weight > 0)
        else {
            return false;
        };
        let msg_a = bft_vote_message(
            expected_chain_id,
            self.height,
            self.view,
            self.phase,
            &self.block_a,
            &self.state_a,
        );
        let msg_b = bft_vote_message(
            expected_chain_id,
            self.height,
            self.view,
            self.phase,
            &self.block_b,
            &self.state_b,
        );
        verify_slh(&member.public_key, msg_a.as_bytes(), &self.sig_a).is_ok()
            && verify_slh(&member.public_key, msg_b.as_bytes(), &self.sig_b).is_ok()
    }
}

/// Computes the exact correlated equivocation penalty burned: `min(1, 3p) * amount` (§7.3).
/// At `p >= 1/3`, 100% of the offender's bond (MOTE and LP shares) is burned.
pub fn equivocation_penalty_amount(amount: u128, equivocating_weight: u128, total_weight: u128) -> u128 {
    if total_weight == 0 || equivocating_weight == 0 {
        return 0;
    }
    if equivocating_weight.saturating_mul(3) >= total_weight {
        return amount;
    }
    let numerator = amount.saturating_mul(equivocating_weight.saturating_mul(3));
    numerator / total_weight
}

/// Applies correlated equivocation burn across all offenders for **both MOTE and LP shares**
/// (operator first-loss burned first, unbonding balances remain slashable).
pub fn slash_equivocators(
    bonds: &mut [ValidatorBond],
    offenders: &[Digest],
    equivocating_weight: u128,
    total_weight: u128,
) -> SlashSummary {
    let mut summary = SlashSummary::default();
    for b in bonds.iter_mut() {
        if offenders.contains(&b.validator_id) {
            let mote_pen = equivocation_penalty_amount(
                b.total_slashable_mote(),
                equivocating_weight,
                total_weight,
            );
            let lp_pen = equivocation_penalty_amount(
                b.total_slashable_lp(),
                equivocating_weight,
                total_weight,
            );
            summary.mote_burned = summary.mote_burned.saturating_add(b.apply_mote_slash(mote_pen));
            summary.lp_shares_burned = summary.lp_shares_burned.saturating_add(b.apply_lp_slash(lp_pen));
        }
    }
    summary
}

/// Gradual inactivity leak while finality is stalled (§7.3):
/// computes active and total weights via [`compute_effective_weights`] (including LP weight)
/// and leaks both MOTE and LP shares from non-voting validators until active set > 2/3.
pub fn apply_inactivity_leak(
    bonds: &mut [ValidatorBond],
    lp_val: &LpValuation,
    active_ids: &[Digest],
    leak_bps: u128,
) -> SlashSummary {
    let weights = compute_effective_weights(bonds, lp_val);
    let active_total: u128 = weights
        .iter()
        .filter(|(id, _)| active_ids.contains(id))
        .fold(0u128, |acc, &(_, w)| acc.saturating_add(w));
    let total: u128 = weights.iter().fold(0u128, |acc, &(_, w)| acc.saturating_add(w));
    if gt_two_thirds(active_total, total) {
        return SlashSummary::default();
    }
    let mut summary = SlashSummary::default();
    let clamped = leak_bps.min(10_000);
    for b in bonds.iter_mut() {
        if !active_ids.contains(&b.validator_id) {
            let m_leak = b.active_mote().saturating_mul(clamped) / 10_000;
            let m_leak = if m_leak == 0 && b.active_mote() > 0 && clamped > 0 { 1 } else { m_leak };
            summary.mote_burned = summary.mote_burned.saturating_add(b.apply_mote_slash(m_leak));

            let lp_leak = b.lp_shares.saturating_mul(clamped) / 10_000;
            let lp_leak = if lp_leak == 0 && b.lp_shares > 0 && clamped > 0 { 1 } else { lp_leak };
            summary.lp_shares_burned = summary.lp_shares_burned.saturating_add(b.apply_lp_slash(lp_leak));
        }
    }
    summary
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::bonds::DEFAULT_LP_HAIRCUT_BPS;
    use mote_kernel::hash::{chain_id_hash, domain_hash};
    use mote_kernel::slh_dsa::SlhKeypair;

    #[test]
    fn equivocation_slashes_both_mote_and_lp_and_checks_age_and_weight() {
        let lp_val = LpValuation { min_twap_mote_per_share_micro: 1_000_000, haircut_bps: DEFAULT_LP_HAIRCUT_BPS };
        assert_eq!(equivocation_penalty_amount(1_000, 100, 1_000), 300);
        assert_eq!(equivocation_penalty_amount(1_000, 334, 1_000), 1_000);
        assert_eq!(equivocation_penalty_amount(1_000, 1, 3), 1_000);

        let cid = chain_id_hash("mote-v0.3-devnet");
        let kp = SlhKeypair::from_seed([41u8; 32]);
        let active_mem = CommitteeMember { id: kp.key_hash(), public_key: kp.public_key(), weight: 100 };
        let zero_mem = CommitteeMember { weight: 0, ..active_mem };
        let ba = domain_hash(b"A", &[b"1"]);
        let bb = domain_hash(b"B", &[b"2"]);
        let ma = bft_vote_message(&cid, 1, 0, BftPhase::Notarize, &ba, &ba);
        let mb = bft_vote_message(&cid, 1, 0, BftPhase::Notarize, &bb, &bb);
        let proof = EquivocationProof {
            chain_id_hash: cid,
            validator_id: kp.key_hash(),
            offense_day: 10,
            height: 1,
            view: 0,
            phase: BftPhase::Notarize,
            block_a: ba,
            state_a: ba,
            sig_a: kp.sign(ma.as_bytes()),
            block_b: bb,
            state_b: bb,
            sig_b: kp.sign(mb.as_bytes()),
        };
        assert!(proof.verify(&cid, 31, &[active_mem])); // exact 21d boundary ok
        assert!(!proof.verify(&cid, 32, &[active_mem])); // 22d expired
        assert!(!proof.verify(&cid, 10, &[zero_mem])); // zero weight rejected

        let ids: Vec<Digest> = (0..3).map(|i| domain_hash(b"V", &[&[i]])).collect();
        let mut bonds = vec![
            ValidatorBond::new(ids[0], 100, 900, 0, &lp_val, false).unwrap(),
            ValidatorBond::new(ids[1], 100, 900, 0, &lp_val, false).unwrap(),
            ValidatorBond::new(ids[2], 200, 0, 1_000, &lp_val, false).unwrap(), // 200 MOTE + 800 LP-equiv = 1000
        ];
        // Leak inactive LP-backed validator (both MOTE and LP shares burned!).
        let leak = apply_inactivity_leak(&mut bonds, &lp_val, &ids[..2], 500);
        assert!(leak.mote_burned > 0 && leak.lp_shares_burned > 0);
        let weights = compute_effective_weights(&bonds, &lp_val);
        let active: u128 = weights[..2].iter().map(|&(_, w)| w).sum();
        let total: u128 = weights.iter().map(|&(_, w)| w).sum();
        assert!(gt_two_thirds(active, total));
        assert_eq!(apply_inactivity_leak(&mut bonds, &lp_val, &ids[..2], 500), SlashSummary::default());

        // Full 1/3 equivocation burns 100% of both remaining MOTE and LP shares.
        let s = slash_equivocators(&mut bonds, &[ids[2]], 1_000, 3_000);
        assert!(s.mote_burned > 0 && s.lp_shares_burned > 0);
        assert_eq!(bonds[2].total_slashable_mote(), 0);
        assert_eq!(bonds[2].total_slashable_lp(), 0);
    }
}
