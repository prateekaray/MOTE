//! Correlated equivocation slashing and inactivity leak (§7.3).
//!
//! **No automatic omission slashing (§7.4):** nobody can prove from a signed message
//! alone when a particular validator received it. Censorship resistance uses
//! FOCIL-style inclusion lists (`crate::inclusion_list`).

use crate::bonds::ValidatorBond;
use mote_kernel::hash::Digest;
use mote_kernel::proof::{bft_vote_message, BftPhase, CommitteeMember};
use mote_kernel::slh_dsa::{verify_slh, SlhSignature};

/// Proof that a validator signed two conflicting blocks at the same `(chain_id, height, view, phase)`.
#[derive(Clone, Debug)]
pub struct EquivocationProof {
    /// Chain ID digest.
    pub chain_id_hash: Digest,
    /// Offender validator ID.
    pub validator_id: Digest,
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
    /// Verifies both signatures belong to the committee member and actually conflict.
    pub fn verify(&self, expected_chain_id: &Digest, committee: &[CommitteeMember]) -> bool {
        if &self.chain_id_hash != expected_chain_id {
            return false;
        }
        if self.block_a == self.block_b && self.state_a == self.state_b {
            return false;
        }
        let Some(member) = committee.iter().find(|m| m.id == self.validator_id) else {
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

/// Computes the exact correlated equivocation penalty burned: `min(1, 3p) * bond` (§7.3).
/// At `p >= 1/3`, 100% of the offender's bond is burned.
pub fn equivocation_penalty_amount(bond: u128, equivocating_weight: u128, total_weight: u128) -> u128 {
    if total_weight == 0 || equivocating_weight == 0 {
        return 0;
    }
    if equivocating_weight.saturating_mul(3) >= total_weight {
        return bond;
    }
    let numerator = bond.saturating_mul(equivocating_weight.saturating_mul(3));
    numerator / total_weight
}

/// Applies correlated equivocation burn across all offenders (operator first-loss burned first).
/// Returns total MOTE permanently burned.
pub fn slash_equivocators(
    bonds: &mut [ValidatorBond],
    offenders: &[Digest],
    equivocating_weight: u128,
    total_weight: u128,
) -> u128 {
    let mut total_burned = 0u128;
    for b in bonds.iter_mut() {
        if offenders.contains(&b.validator_id) {
            let penalty = equivocation_penalty_amount(
                b.total_slashable_mote(),
                equivocating_weight,
                total_weight,
            );
            total_burned = total_burned.saturating_add(b.apply_mote_slash(penalty));
        }
    }
    total_burned
}

/// Gradual inactivity leak while finality is stalled (§7.3):
/// leaks `leak_bps` per stalled epoch from non-voting validators until active set > 2/3.
/// Returns total MOTE burned.
pub fn apply_inactivity_leak(
    bonds: &mut [ValidatorBond],
    active_ids: &[Digest],
    leak_bps: u128,
) -> u128 {
    let active_total: u128 = bonds
        .iter()
        .filter(|b| active_ids.contains(&b.validator_id))
        .map(ValidatorBond::active_mote)
        .sum();
    let total: u128 = bonds.iter().map(ValidatorBond::active_mote).sum();
    if mote_kernel::proof::gt_two_thirds(active_total, total) {
        return 0; // Active set already has >2/3; no leak needed.
    }
    let mut burned = 0u128;
    let clamped = leak_bps.min(10_000);
    for b in bonds.iter_mut() {
        if !active_ids.contains(&b.validator_id) {
            let leak = b.active_mote().saturating_mul(clamped) / 10_000;
            let leak = if leak == 0 && b.active_mote() > 0 && clamped > 0 { 1 } else { leak };
            burned = burned.saturating_add(b.apply_mote_slash(leak));
        }
    }
    burned
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::domain_hash;

    #[test]
    fn equivocation_burns_100pct_at_one_third_and_inactivity_leak_restores_quorum() {
        assert_eq!(equivocation_penalty_amount(1_000, 100, 1_000), 300); // p=10% -> 30%
        assert_eq!(equivocation_penalty_amount(1_000, 334, 1_000), 1_000); // p=33.4% -> 100%
        assert_eq!(equivocation_penalty_amount(1_000, 1, 3), 1_000); // exact 1/3 -> 100%

        let ids: Vec<Digest> = (0..3).map(|i| domain_hash(b"V", &[&[i]])).collect();
        let mut bonds: Vec<ValidatorBond> = ids
            .iter()
            .map(|&id| ValidatorBond::new(id, 100, 900, 0, false).unwrap())
            .collect();
        // 2 active (66.67% — NOT > 2/3!), 1 offline -> leak reduces offline until active > 2/3.
        let burned = apply_inactivity_leak(&mut bonds, &ids[..2], 500);
        assert!(burned > 0);
        let active: u128 = bonds[..2].iter().map(ValidatorBond::active_mote).sum();
        let total: u128 = bonds.iter().map(ValidatorBond::active_mote).sum();
        assert!(mote_kernel::proof::gt_two_thirds(active, total));
        // Once active > 2/3, no further leak occurs.
        assert_eq!(apply_inactivity_leak(&mut bonds, &ids[..2], 500), 0);
    }
}
