//! Automated Proof-of-Folding slashing regimes:
//! 1. **Equivocation (Double-Finality):** Correlated slash `min(1.0, 3.0 * p) * B_i`, `F_i = 0`.
//!    At `p >= 33.4%`, `100%` of `B_i` is slashed.
//! 2. **Censorship (Omission Fraud Proof):** Omitting an intent paying `>= 2x` median slot fee
//!    for `> 3` consecutive slots while including lower-fee intents slashes `5%` of `B_i` and halves `F_i`.
//! 3. **Liveness Fault:** Offline Folders decay `F_i` at `4x` normal rate and leak `0.1%` of `B_i` per missed epoch.

use std::fmt;

use mote_kernel::hash::{domain_hash, Digest};
use mote_kernel::pq_sig::{PqError, PqPublicKey, PqSignature};
use mote_prover::folder::FolderVote;

use crate::weights::{decay_burned_fees, FolderState};

/// Parts-per-million denominator (`100% = 1_000_000 ppm`).
pub const PPM_DENOM: u128 = 1_000_000;

/// Censorship bond slash percentage (`5% = 50_000 ppm`).
pub const CENSORSHIP_SLASH_PPM: u128 = 50_000;

/// Liveness leak percentage per missed epoch (`0.1% = 1_000 ppm`).
pub const LIVENESS_LEAK_PPM: u128 = 1_000;

/// Minimum consecutive omitted slots required to trigger a censorship slash (`> 3` means `>= 4`).
pub const MIN_OMITTED_SLOTS_EXCLUSIVE: usize = 3;

/// Errors returned while validating slashing evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashError {
    /// Equivocation evidence did not have two distinct block hashes at the same height.
    InvalidEquivocation(&'static str),
    /// Vote signature inside equivocation evidence was invalid.
    InvalidSignature(PqError),
    /// Omission fraud proof did not satisfy censorship trigger conditions.
    InvalidOmissionProof(&'static str),
    /// Total active consensus weight cannot be zero when computing slash ratio.
    ZeroTotalWeight,
}

impl fmt::Display for SlashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEquivocation(m) => write!(f, "invalid equivocation evidence: {m}"),
            Self::InvalidSignature(e) => write!(f, "invalid PQ signature in evidence: {e}"),
            Self::InvalidOmissionProof(m) => write!(f, "invalid omission fraud proof: {m}"),
            Self::ZeroTotalWeight => write!(f, "total consensus weight is zero"),
        }
    }
}

impl std::error::Error for SlashError {}

/// Outcome summary returned by all three automated slashing regimes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlashReport {
    /// Folder penalized.
    pub folder_id: Digest,
    /// Amount of LP bond `B_i` slashed or leaked.
    pub bond_slashed: u128,
    /// Amount of burned-fee capital `F_i` destroyed or decayed.
    pub fee_credit_burned: u128,
    /// Remaining `B_i` after penalty.
    pub remaining_bond_b: u128,
    /// Remaining `F_i` after penalty.
    pub remaining_fee_f: u128,
    /// Slash fraction in parts-per-million (`1_000_000 = 100%`).
    pub slash_ppm: u128,
}

/// Cryptographic evidence proving a Folder double-signed two conflicting blocks at one height.
#[derive(Clone, Debug)]
pub struct EquivocationEvidence {
    /// Offending Folder identifier.
    pub folder_id: Digest,
    /// Conflicting block height.
    pub height: u64,
    /// First signed vote.
    pub vote_a: FolderVote,
    /// Second signed vote for a distinct block hash at the same height.
    pub vote_b: FolderVote,
}

impl EquivocationEvidence {
    /// Verifies both conflicting votes carry valid PQ signatures from `folder_pk`.
    pub fn verify(&self, folder_pk: &PqPublicKey) -> Result<(), SlashError> {
        if self.vote_a.folder_id != self.folder_id || self.vote_b.folder_id != self.folder_id {
            return Err(SlashError::InvalidEquivocation("folder id mismatch"));
        }
        if self.vote_a.block_height != self.height || self.vote_b.block_height != self.height {
            return Err(SlashError::InvalidEquivocation("height mismatch"));
        }
        if self.vote_a.chain_id_hash != self.vote_b.chain_id_hash {
            return Err(SlashError::InvalidEquivocation("chain_id mismatch"));
        }
        if self.vote_a.view != self.vote_b.view || self.vote_a.phase != self.vote_b.phase {
            return Err(SlashError::InvalidEquivocation("view or phase mismatch"));
        }
        if self.vote_a.block_hash == self.vote_b.block_hash
            && self.vote_a.state_root == self.vote_b.state_root
        {
            return Err(SlashError::InvalidEquivocation(
                "votes attest identical block hash and state root",
            ));
        }
        folder_pk
            .verify(&self.vote_a.message(), &self.vote_a.signature)
            .map_err(SlashError::InvalidSignature)?;
        folder_pk
            .verify(&self.vote_b.message(), &self.vote_b.signature)
            .map_err(SlashError::InvalidSignature)?;
        Ok(())
    }
}

use crate::weights::mul_div_u128;

/// Applies Regime 1 (Equivocation): correlated slash `min(1.0, 3.0 * p) * B_i` and `F_i = 0`.
///
/// `equivocating_weight` is the combined weight of all equivocating Folders in the incident,
/// and `total_weight` is the total active network consensus weight.
pub fn apply_equivocation_slash(
    folder: &mut FolderState,
    equivocating_weight: u128,
    total_weight: u128,
) -> Result<SlashReport, SlashError> {
    if total_weight == 0 {
        return Err(SlashError::ZeroTotalWeight);
    }
    let capped_eq = equivocating_weight.min(total_weight);
    // Exact correlated slash: min(1.0, 3.0 * capped_eq / total_weight) in ppm without 1 ppm loss at 1/3.
    let slash_ppm = if mote_kernel::predicate::u256_mul(capped_eq, 3)
        >= mote_kernel::predicate::u256_mul(total_weight, 1)
    {
        PPM_DENOM
    } else {
        mul_div_u128(capped_eq.saturating_mul(3), PPM_DENOM, total_weight).min(PPM_DENOM)
    };

    let bond_slashed = mul_div_u128(folder.lp_bond_b, slash_ppm, PPM_DENOM);
    let fee_burned = folder.burned_fee_f;

    folder.lp_bond_b = folder.lp_bond_b.saturating_sub(bond_slashed);
    folder.burned_fee_f = 0;
    folder.slashed = true;

    Ok(SlashReport {
        folder_id: folder.id,
        bond_slashed,
        fee_credit_burned: fee_burned,
        remaining_bond_b: folder.lp_bond_b,
        remaining_fee_f: 0,
        slash_ppm,
    })
}

/// Record of a lower-fee transaction included in a slot where a valid high-fee intent was omitted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IncludedTxRecord {
    /// Slot number.
    pub slot: u64,
    /// Fee paid by the included transaction.
    pub fee_paid: u128,
    /// Hash of the included transaction.
    pub tx_hash: Digest,
}

/// Signed gossip witness attesting that the omitted intent was broadcast before slot assembly.
#[derive(Clone, Debug)]
pub struct GossipWitness {
    /// Witnessing peer public key.
    pub witness_pk: PqPublicKey,
    /// Slot by which the intent was already propagated.
    pub observed_slot: u64,
    /// Signature over `(intent_id, intent_fee, observed_slot)`.
    pub signature: PqSignature,
}

impl GossipWitness {
    /// Canonical signing message for a gossip omission witness.
    pub fn sign_message(intent_id: &Digest, intent_fee: u128, observed_slot: u64) -> Digest {
        domain_hash(
            b"MOTE:GOSSIP_WIT:V1",
            &[
                intent_id.as_bytes(),
                &intent_fee.to_le_bytes(),
                &observed_slot.to_le_bytes(),
            ],
        )
    }
}

/// Draft structure for an Omission Fraud Proof (NOT wired into consensus slashing).
///
/// See `docs/OMISSION_PROOFS.md` for why self-asserted `omitted_slots`,
/// `median_slot_fees`, `lower_fee_included`, and witness timestamps do not prove
/// receipt, censorship timing, transaction validity, or culpable proposer identity.
#[derive(Clone, Debug)]
pub struct OmissionFraudProof {
    /// Censored intent identifier.
    pub intent_id: Digest,
    /// Fee offered by the omitted intent.
    pub intent_fee: u128,
    /// Consecutive slots in which the intent was omitted (must be `> 3`).
    pub omitted_slots: Vec<u64>,
    /// Median slot fee for each corresponding omitted slot.
    pub median_slot_fees: Vec<u128>,
    /// Lower-fee transactions actually included during those omitted slots.
    pub lower_fee_included: Vec<IncludedTxRecord>,
    /// Cryptographic gossip witness attesting timely propagation prior to omission.
    pub gossip_witnesses: Vec<GossipWitness>,
}

/// Unwired draft validator for [`OmissionFraudProof`] arithmetic checks.
///
/// **Warning:** Do NOT wire this directly into live slashing. It does not prove
/// that the referenced transaction was valid, that it actually reached the block
/// proposer before slot cutoff, that the referenced `median_slot_fees` or
/// `lower_fee_included` match finalized blocks, or which proposer omitted it.
pub fn verify_omission_fraud_proof(proof: &OmissionFraudProof) -> Result<(), SlashError> {
    if proof.omitted_slots.len() <= MIN_OMITTED_SLOTS_EXCLUSIVE {
        return Err(SlashError::InvalidOmissionProof(
            "must prove > 3 consecutive omitted slots",
        ));
    }
    if proof.omitted_slots.len() != proof.median_slot_fees.len() {
        return Err(SlashError::InvalidOmissionProof(
            "omitted_slots and median_slot_fees length mismatch",
        ));
    }
    // Check strict consecutive slot ordering.
    for pair in proof.omitted_slots.windows(2) {
        if pair[0].checked_add(1) != Some(pair[1]) {
            return Err(SlashError::InvalidOmissionProof(
                "omitted slots are not consecutive",
            ));
        }
    }
    // Offered fee must be >= 2x median slot fee for every omitted slot.
    for &median in &proof.median_slot_fees {
        let min_fee = median.checked_mul(2).ok_or(SlashError::InvalidOmissionProof(
            "median slot fee overflow",
        ))?;
        if proof.intent_fee < min_fee || median == 0 {
            return Err(SlashError::InvalidOmissionProof(
                "intent fee must be >= 2x positive median slot fee",
            ));
        }
    }
    // Must show at least one lower-fee tx was included during the omitted window.
    let first_slot = proof.omitted_slots[0];
    let last_slot = proof.omitted_slots[proof.omitted_slots.len() - 1];
    let has_lower = proof
        .lower_fee_included
        .iter()
        .any(|tx| tx.slot >= first_slot && tx.slot <= last_slot && tx.fee_paid < proof.intent_fee);
    if !has_lower {
        return Err(SlashError::InvalidOmissionProof(
            "no lower-fee transaction included during omitted slot window",
        ));
    }
    // Verify at least one valid PQ gossip witness observed the intent at or before the first slot.
    if proof.gossip_witnesses.is_empty() {
        return Err(SlashError::InvalidOmissionProof("missing gossip witness"));
    }
    let mut verified_early = false;
    for w in &proof.gossip_witnesses {
        let msg = GossipWitness::sign_message(&proof.intent_id, proof.intent_fee, w.observed_slot);
        w.witness_pk
            .verify(&msg, &w.signature)
            .map_err(SlashError::InvalidSignature)?;
        if w.observed_slot <= first_slot {
            verified_early = true;
        }
    }
    if !verified_early {
        return Err(SlashError::InvalidOmissionProof(
            "gossip witness did not observe intent before omitted slot window",
        ));
    }
    Ok(())
}

/// Applies Regime 2 (Censorship): validates [`OmissionFraudProof`], slashes `5%` of `B_i`, and halves `F_i`.
pub fn apply_censorship_slash(
    folder: &mut FolderState,
    proof: &OmissionFraudProof,
) -> Result<SlashReport, SlashError> {
    verify_omission_fraud_proof(proof)?;
    let bond_slashed = mul_div_u128(folder.lp_bond_b, CENSORSHIP_SLASH_PPM, PPM_DENOM);
    let new_fee = folder.burned_fee_f / 2;
    let fee_burned = folder.burned_fee_f.saturating_sub(new_fee);

    folder.lp_bond_b = folder.lp_bond_b.saturating_sub(bond_slashed);
    folder.burned_fee_f = new_fee;
    folder.slashed = true;

    Ok(SlashReport {
        folder_id: folder.id,
        bond_slashed,
        fee_credit_burned: fee_burned,
        remaining_bond_b: folder.lp_bond_b,
        remaining_fee_f: folder.burned_fee_f,
        slash_ppm: CENSORSHIP_SLASH_PPM,
    })
}

/// Applies Regime 3 (Liveness Fault): decays `F_i` at `4x` normal rate and leaks `0.1%` of `B_i`
/// per missed epoch.
pub fn apply_liveness_fault(folder: &mut FolderState, missed_epochs: u64) -> SlashReport {
    let start_b = folder.lp_bond_b;
    let start_f = folder.burned_fee_f;

    // Exact fixed-point (1 - 0.001)^missed_epochs via O(log n) binary exponentiation.
    let mut base: u128 = PPM_DENOM - LIVENESS_LEAK_PPM;
    let mut factor: u128 = PPM_DENOM;
    let mut exp = missed_epochs;
    while exp > 0 {
        if exp & 1 == 1 {
            factor = mul_div_u128(factor, base, PPM_DENOM);
        }
        exp >>= 1;
        if exp > 0 {
            base = mul_div_u128(base, base, PPM_DENOM);
        }
    }
    let cur_b = mul_div_u128(start_b, factor, PPM_DENOM);
    let cur_f = decay_burned_fees(start_f, missed_epochs, true);

    let bond_slashed = start_b.saturating_sub(cur_b);
    let fee_burned = start_f.saturating_sub(cur_f);
    let slash_ppm = if start_b > 0 {
        mul_div_u128(bond_slashed, PPM_DENOM, start_b)
    } else {
        0
    };

    folder.lp_bond_b = cur_b;
    folder.burned_fee_f = cur_f;
    folder.missed_epochs = folder.missed_epochs.saturating_add(missed_epochs);

    SlashReport {
        folder_id: folder.id,
        bond_slashed,
        fee_credit_burned: fee_burned,
        remaining_bond_b: cur_b,
        remaining_fee_f: cur_f,
        slash_ppm,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::pq_sig::PqKeypair;

    #[test]
    fn equivocation_34_percent_slashes_100_percent_and_zeroes_f() {
        let mut f = FolderState::new(domain_hash(b"F", &[b"evil"]), 1_000_000, 50_000);
        let report = apply_equivocation_slash(&mut f, 340, 1_000).unwrap();
        assert_eq!(report.slash_ppm, PPM_DENOM);
        assert_eq!(f.lp_bond_b, 0);
        assert_eq!(f.burned_fee_f, 0);
        assert!(f.slashed);
    }

    #[test]
    fn equivocation_33_4_percent_already_hits_100_percent() {
        let mut f = FolderState::new(domain_hash(b"F", &[b"cartel"]), 5_000_000, 200_000);
        let report = apply_equivocation_slash(&mut f, 334, 1_000).unwrap();
        assert_eq!(report.slash_ppm, PPM_DENOM);
        assert_eq!(f.lp_bond_b, 0);
        assert_eq!(f.burned_fee_f, 0);
    }

    #[test]
    fn omission_fraud_proof_slashes_5_percent_and_halves_f() {
        let mut wit_kp = PqKeypair::from_seed([0x99u8; 32], 2).unwrap();
        let intent_id = domain_hash(b"INTENT", &[b"censored-swap"]);
        let intent_fee = 200u128;
        let wit_sig = wit_kp
            .sign(&GossipWitness::sign_message(&intent_id, intent_fee, 10))
            .unwrap();
        let proof = OmissionFraudProof {
            intent_id,
            intent_fee,
            omitted_slots: vec![10, 11, 12, 13],
            median_slot_fees: vec![100, 100, 100, 100],
            lower_fee_included: vec![IncludedTxRecord {
                slot: 11,
                fee_paid: 90,
                tx_hash: domain_hash(b"TX", &[b"low"]),
            }],
            gossip_witnesses: vec![GossipWitness {
                witness_pk: wit_kp.public_key(),
                observed_slot: 10,
                signature: wit_sig,
            }],
        };

        let mut censor = FolderState::new(domain_hash(b"F", &[b"censor"]), 1_000_000, 40_000);
        let report = apply_censorship_slash(&mut censor, &proof).unwrap();
        assert_eq!(report.bond_slashed, 50_000);
        assert_eq!(censor.lp_bond_b, 950_000);
        assert_eq!(censor.burned_fee_f, 20_000);

        // Negative: only 3 omitted slots must NOT trigger slashing (needs > 3).
        let mut short_proof = proof;
        short_proof.omitted_slots = vec![10, 11, 12];
        short_proof.median_slot_fees = vec![100, 100, 100];
        assert!(verify_omission_fraud_proof(&short_proof).is_err());
    }

    #[test]
    fn liveness_fault_leaks_bond_and_4x_decays_f() {
        let mut f = FolderState::new(domain_hash(b"F", &[b"offline"]), 1_000_000, 1_000_000);
        let report = apply_liveness_fault(&mut f, 10);
        // After 10 missed epochs at 0.1% leak each: ~990,045 remaining (~9,955 leaked).
        assert!(report.bond_slashed > 9_900 && report.bond_slashed < 10_000);
        assert_eq!(f.missed_epochs, 10);
        // 4x decay over 10 epochs is strictly stronger than normal 1x decay over 10 epochs.
        let normal_f = decay_burned_fees(1_000_000, 10, false);
        assert!(f.burned_fee_f < normal_f);
    }

    #[test]
    fn slashing_handles_huge_u128_bonds_and_rejects_omission_overflow() {
        // Huge bond > u128::MAX / PPM_DENOM must slash accurately via 256-bit math.
        let huge = (u128::MAX / 20) * 10;
        let mut f = FolderState::new(domain_hash(b"F", &[b"whale"]), huge, 10_000);
        let rep = apply_equivocation_slash(&mut f, huge / 10, huge).unwrap();
        assert_eq!(rep.slash_ppm, 300_000);
        let expected_slash = (huge / 10) * 3;
        assert_eq!(rep.bond_slashed, expected_slash);

        let mut wit_kp = PqKeypair::from_seed([0x77u8; 32], 2).unwrap();
        let intent_id = domain_hash(b"INTENT", &[b"overflow"]);
        let intent_fee = u128::MAX;
        let wit_sig = wit_kp
            .sign(&GossipWitness::sign_message(&intent_id, intent_fee, u64::MAX - 3))
            .unwrap();
        let bad_slot_proof = OmissionFraudProof {
            intent_id,
            intent_fee,
            omitted_slots: vec![u64::MAX - 3, u64::MAX - 2, u64::MAX - 1, u64::MAX],
            median_slot_fees: vec![u128::MAX, u128::MAX, u128::MAX, u128::MAX],
            lower_fee_included: vec![IncludedTxRecord {
                slot: u64::MAX,
                fee_paid: 1,
                tx_hash: domain_hash(b"TX", &[b"1"]),
            }],
            gossip_witnesses: vec![GossipWitness {
                witness_pk: wit_kp.public_key(),
                observed_slot: u64::MAX - 3,
                signature: wit_sig,
            }],
        };
        assert!(verify_omission_fraud_proof(&bad_slot_proof).is_err());
    }

    #[test]
    fn audit_regression_state_root_equivocation_and_exact_one_third() {
        let mut kp = PqKeypair::from_seed([0x88u8; 32], 2).unwrap();
        let fid = domain_hash(b"F", &[b"sr-eq"]);
        let bh = domain_hash(b"B", &[b"same-hash"]);
        let sr1 = domain_hash(b"SR", &[b"1"]);
        let sr2 = domain_hash(b"SR", &[b"2"]);
        let ch = mote_kernel::hash::chain_id_hash(mote_kernel::hash::DEFAULT_CHAIN_ID);
        let phase = mote_kernel::verifier::VotePhase::Prepare;
        let va = FolderVote {
            chain_id_hash: ch,
            folder_id: fid,
            block_height: 7,
            view: 0,
            phase,
            block_hash: bh,
            state_root: sr1,
            signature: kp
                .sign(&FolderVote::sign_message(&ch, 7, 0, phase, &bh, &sr1))
                .unwrap(),
        };
        let vb = FolderVote {
            chain_id_hash: ch,
            folder_id: fid,
            block_height: 7,
            view: 0,
            phase,
            block_hash: bh,
            state_root: sr2,
            signature: kp
                .sign(&FolderVote::sign_message(&ch, 7, 0, phase, &bh, &sr2))
                .unwrap(),
        };
        let ev = EquivocationEvidence {
            folder_id: fid,
            height: 7,
            vote_a: va,
            vote_b: vb,
        };
        assert!(ev.verify(&kp.public_key()).is_ok());

        // Exact 1/3 equivocation now hits 100% slash (no 1 ppm rounding shortfall).
        let mut f = FolderState::new(fid, 1_000_000, 50_000);
        let rep = apply_equivocation_slash(&mut f, 1, 3).unwrap();
        assert_eq!(rep.slash_ppm, PPM_DENOM);
        assert_eq!(rep.remaining_bond_b, 0);
    }
}
