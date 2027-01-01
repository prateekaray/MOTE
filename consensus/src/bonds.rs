//! Slashable bond voting weights, withdrawal windows, LP caps, and delegation (§7.1–§7.3).
//!
//! # Core v0.3 Rules
//! - Weight equals slashable bond (proportional — splitting across identities gains nothing).
//! - **Fees burned never add voting weight (§8).**
//! - Two accepted bond forms:
//!   1. `MOTE`, counted at face value.
//!   2. Canonical `MOTE/USDC` LP shares, counting **only the MOTE side** at the **lowest
//!      time-weighted MOTE per share over the previous epoch**, after a haircut.
//! - LP-backed weight is capped at **1/3** of total bonded weight (initial proposal).
//! - **Unbonding (28 days) > evidence window (21 days)**; both MOTE and LP unbonding remain at risk.
//! - Operators post at least **10%** of **total bonded weight** (MOTE + LP-equivalent) as first-loss capital.

use mote_kernel::hash::Digest;

/// Unbonding withdrawal delay in days (§7.2).
pub const UNBONDING_DAYS: u64 = 28;
/// Equivocation evidence acceptance window in days (§7.2).
pub const EVIDENCE_WINDOW_DAYS: u64 = 21;
/// Initial haircut applied to canonical LP MOTE-side value (`2000` bps = 20% haircut, 80% kept).
pub const DEFAULT_LP_HAIRCUT_BPS: u128 = 2_000;
/// Operator minimum first-loss tranche in bps (`1000` bps = 10% of total bonded weight).
pub const OPERATOR_FIRST_LOSS_BPS: u128 = 1_000;
/// Basis points denominator.
pub const BPS_DENOM: u128 = 10_000;

/// Errors returned by bond registration, unbonding, or weight computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BondError {
    /// Unbonding period would not strictly exceed evidence window.
    UnsafeUnbondingWindow,
    /// Operator posted less than 10% first-loss capital against total bonded weight (MOTE + LP).
    InsufficientOperatorFirstLoss,
    /// Reserve or unvested tokens cannot bond (§10).
    IneligibleTokens,
    /// Withdrawal requested before 28-day cooldown elapsed.
    StillUnbonding {
        /// Day when withdrawal unlocks.
        unlock_day: u64,
    },
    /// Insufficient active bond for requested unbond.
    InsufficientBond,
}

impl core::fmt::Display for BondError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsafeUnbondingWindow => write!(f, "unbonding period must exceed evidence window"),
            Self::InsufficientOperatorFirstLoss => {
                write!(f, "operator must post >= 10% first-loss bond of total bonded weight")
            }
            Self::IneligibleTokens => write!(f, "unvested or reserve tokens cannot bond"),
            Self::StillUnbonding { unlock_day } => write!(f, "bond unbonding until day {unlock_day}"),
            Self::InsufficientBond => write!(f, "insufficient active bond"),
        }
    }
}

impl std::error::Error for BondError {}

/// Canonical LP valuation snapshot from the previous epoch (§7.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LpValuation {
    /// Lowest time-weighted MOTE reserve per LP share (scaled by `10^6`) observed in previous epoch.
    pub min_twap_mote_per_share_micro: u128,
    /// Haircut applied in basis points (e.g., `2000` = 20% haircut).
    pub haircut_bps: u128,
}

impl LpValuation {
    /// Computes the raw MOTE-equivalent weight of `lp_shares` (ignoring USDC side completely).
    pub fn raw_mote_weight(&self, lp_shares: u128) -> u128 {
        let mote_side = lp_shares.saturating_mul(self.min_twap_mote_per_share_micro) / 1_000_000;
        let keep_bps = BPS_DENOM.saturating_sub(self.haircut_bps.min(BPS_DENOM));
        mote_side.saturating_mul(keep_bps) / BPS_DENOM
    }
}

/// Pending withdrawal locked for 28 days — remains fully slashable during unbonding (§7.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnbondingEntry {
    /// MOTE or LP share amount still subject to slashing.
    pub amount: u128,
    /// Day index when withdrawal completes.
    pub unlock_day: u64,
}

/// Validator bond ledger entry separating operator first-loss capital, delegated MOTE, and LP shares.
#[derive(Clone, Debug)]
pub struct ValidatorBond {
    /// Validator account ID (`SlhPublicKey::key_hash()`).
    pub validator_id: Digest,
    /// Operator's own MOTE bond (absorbs slashing first — >= 10% of total bonded weight).
    pub operator_mote: u128,
    /// Delegated MOTE backing.
    pub delegated_mote: u128,
    /// Canonical MOTE/USDC LP shares bonded (only MOTE side counts, capped at 1/3 total).
    pub lp_shares: u128,
    /// Pending MOTE unbonding entries (remain slashable until `unlock_day`).
    pub unbonding: Vec<UnbondingEntry>,
    /// Pending LP share unbonding entries (remain slashable until `unlock_day`).
    pub unbonding_lp: Vec<UnbondingEntry>,
}

impl ValidatorBond {
    /// Creates a new bond entry verifying the **10% operator first-loss rule against total
    /// bonded weight (MOTE + LP-equivalent)** (§7.3).
    pub fn new(
        validator_id: Digest,
        operator_mote: u128,
        delegated_mote: u128,
        lp_shares: u128,
        lp_val: &LpValuation,
        is_reserve_or_unvested: bool,
    ) -> Result<Self, BondError> {
        if is_reserve_or_unvested {
            return Err(BondError::IneligibleTokens);
        }
        let lp_equiv = lp_val.raw_mote_weight(lp_shares);
        let total_weight = operator_mote
            .saturating_add(delegated_mote)
            .saturating_add(lp_equiv);
        if total_weight > 0
            && operator_mote.saturating_mul(BPS_DENOM)
                < total_weight.saturating_mul(OPERATOR_FIRST_LOSS_BPS)
        {
            return Err(BondError::InsufficientOperatorFirstLoss);
        }
        Ok(Self {
            validator_id,
            operator_mote,
            delegated_mote,
            lp_shares,
            unbonding: Vec::new(),
            unbonding_lp: Vec::new(),
        })
    }

    /// Total active MOTE bonded (operator + delegated).
    pub fn active_mote(&self) -> u128 {
        self.operator_mote.saturating_add(self.delegated_mote)
    }

    /// Total slashable MOTE including unbonding entries.
    pub fn total_slashable_mote(&self) -> u128 {
        let unb: u128 = self.unbonding.iter().map(|u| u.amount).sum();
        self.active_mote().saturating_add(unb)
    }

    /// Total slashable LP shares including LP unbonding entries.
    pub fn total_slashable_lp(&self) -> u128 {
        let unb: u128 = self.unbonding_lp.iter().map(|u| u.amount).sum();
        self.lp_shares.saturating_add(unb)
    }

    /// Begins a 28-day MOTE unbonding withdrawal (delegated MOTE first, then operator MOTE).
    pub fn request_unbond(&mut self, amount: u128, current_day: u64) -> Result<u64, BondError> {
        if UNBONDING_DAYS <= EVIDENCE_WINDOW_DAYS {
            return Err(BondError::UnsafeUnbondingWindow);
        }
        if amount > self.active_mote() {
            return Err(BondError::InsufficientBond);
        }
        let from_del = amount.min(self.delegated_mote);
        self.delegated_mote -= from_del;
        self.operator_mote -= amount - from_del;
        let unlock_day = current_day.saturating_add(UNBONDING_DAYS);
        self.unbonding.push(UnbondingEntry { amount, unlock_day });
        Ok(unlock_day)
    }

    /// Begins a 28-day LP share unbonding withdrawal (remains slashable until `unlock_day`).
    pub fn request_unbond_lp(&mut self, shares: u128, current_day: u64) -> Result<u64, BondError> {
        if UNBONDING_DAYS <= EVIDENCE_WINDOW_DAYS {
            return Err(BondError::UnsafeUnbondingWindow);
        }
        if shares > self.lp_shares {
            return Err(BondError::InsufficientBond);
        }
        self.lp_shares -= shares;
        let unlock_day = current_day.saturating_add(UNBONDING_DAYS);
        self.unbonding_lp.push(UnbondingEntry { amount: shares, unlock_day });
        Ok(unlock_day)
    }

    /// Claims matured MOTE unbonding entries on or after `current_day`.
    pub fn claim_matured(&mut self, current_day: u64) -> u128 {
        let mut withdrawn = 0u128;
        self.unbonding.retain(|u| {
            if current_day >= u.unlock_day {
                withdrawn = withdrawn.saturating_add(u.amount);
                false
            } else {
                true
            }
        });
        withdrawn
    }

    /// Claims matured LP unbonding entries on or after `current_day`.
    pub fn claim_matured_lp(&mut self, current_day: u64) -> u128 {
        let mut withdrawn = 0u128;
        self.unbonding_lp.retain(|u| {
            if current_day >= u.unlock_day {
                withdrawn = withdrawn.saturating_add(u.amount);
                false
            } else {
                true
            }
        });
        withdrawn
    }

    /// Applies a MOTE slash amount: burns operator first-loss capital first,
    /// then delegated active MOTE, then unbonding MOTE entries (§7.2, §7.3).
    pub fn apply_mote_slash(&mut self, mut slash: u128) -> u128 {
        let mut burned = 0u128;
        let hit_op = slash.min(self.operator_mote);
        self.operator_mote -= hit_op;
        slash -= hit_op;
        burned += hit_op;

        let hit_del = slash.min(self.delegated_mote);
        self.delegated_mote -= hit_del;
        slash -= hit_del;
        burned += hit_del;

        for entry in &mut self.unbonding {
            if slash == 0 {
                break;
            }
            let hit = slash.min(entry.amount);
            entry.amount -= hit;
            slash -= hit;
            burned += hit;
        }
        self.unbonding.retain(|e| e.amount > 0);
        burned
    }

    /// Burns `shares` from active LP shares first, then unbonding LP entries (§7.2, §7.3).
    pub fn apply_lp_slash(&mut self, mut shares: u128) -> u128 {
        let mut burned = 0u128;
        let hit_active = shares.min(self.lp_shares);
        self.lp_shares -= hit_active;
        shares -= hit_active;
        burned += hit_active;

        for entry in &mut self.unbonding_lp {
            if shares == 0 {
                break;
            }
            let hit = shares.min(entry.amount);
            entry.amount -= hit;
            shares -= hit;
            burned += hit;
        }
        self.unbonding_lp.retain(|e| e.amount > 0);
        burned
    }
}

/// Computes effective voting weights for a validator set enforcing the **1/3 LP cap** (§7.1).
///
/// If total raw LP weight exceeds `1/2` of total MOTE weight (which equals `1/3` of combined
/// `MOTE + LP` weight), every validator's LP-backed weight is scaled down proportionally.
/// Note: fees burned are NOT an input and contribute **zero** voting weight.
pub fn compute_effective_weights(
    bonds: &[ValidatorBond],
    lp_val: &LpValuation,
) -> Vec<(Digest, u128)> {
    let total_mote: u128 = bonds.iter().fold(0u128, |acc, b| acc.saturating_add(b.active_mote()));
    let raw_lps: Vec<u128> = bonds
        .iter()
        .map(|b| lp_val.raw_mote_weight(b.lp_shares))
        .collect();
    let total_raw_lp: u128 = raw_lps.iter().fold(0u128, |acc, &w| acc.saturating_add(w));

    // LP <= (1/3) * (MOTE + LP)  <=>  LP <= MOTE / 2.
    let max_lp_total = total_mote / 2;
    bonds
        .iter()
        .zip(raw_lps.iter())
        .map(|(b, &raw_lp)| {
            let eff_lp = if total_raw_lp > max_lp_total && total_raw_lp > 0 {
                raw_lp.saturating_mul(max_lp_total) / total_raw_lp
            } else {
                raw_lp
            };
            (b.validator_id, b.active_mote().saturating_add(eff_lp))
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::domain_hash;

    #[test]
    fn lp_weight_capped_at_one_third_first_loss_includes_lp_and_unbonding_stays_slashable() {
        let lp_val = LpValuation {
            min_twap_mote_per_share_micro: 1_000_000, // 1 MOTE per LP
            haircut_bps: DEFAULT_LP_HAIRCUT_BPS,      // 20% haircut -> 0.8 MOTE/LP
        };
        let v1 = domain_hash(b"V", &[b"1"]);
        let v2 = domain_hash(b"V", &[b"2"]);
        let b1 = ValidatorBond::new(v1, 100, 900, 0, &lp_val, false).unwrap(); // 1000 MOTE
        // LP-only validator with 0 operator MOTE must be rejected under 10% first-loss rule!
        assert_eq!(
            ValidatorBond::new(v2, 0, 0, 5_000, &lp_val, false).unwrap_err(),
            BondError::InsufficientOperatorFirstLoss
        );
        // Posting 450 operator MOTE covers >=10% of (450 + 4000 = 4450).
        let mut b2 = ValidatorBond::new(v2, 450, 0, 5_000, &lp_val, false).unwrap();

        let weights = compute_effective_weights(&[b1.clone(), b2.clone()], &lp_val);
        // Total MOTE = 1450 -> max LP = 725 (< 4000 raw LP -> capped to 725).
        assert_eq!(weights[0].1, 1_000);
        assert_eq!(weights[1].1, 450 + 725);
        assert!(weights[1].1 >= 450);
        assert!(725 * 3 <= weights[0].1 + weights[1].1);

        // Unvested / reserve tokens cannot bond.
        assert_eq!(
            ValidatorBond::new(v1, 100, 0, 0, &lp_val, true).unwrap_err(),
            BondError::IneligibleTokens
        );
        // Operator < 10% first-loss rejected.
        assert_eq!(
            ValidatorBond::new(v1, 99, 901, 0, &lp_val, false).unwrap_err(),
            BondError::InsufficientOperatorFirstLoss
        );

        // LP unbonding stays slashable for 28 days (> 21 day evidence window).
        let lp_unlock = b2.request_unbond_lp(2_000, 10).unwrap();
        assert_eq!(lp_unlock, 38);
        assert_eq!(b2.claim_matured_lp(37), 0);
        assert_eq!(b2.total_slashable_lp(), 5_000);
        assert_eq!(b2.apply_lp_slash(4_000), 4_000);
        assert_eq!(b2.lp_shares, 0);
        assert_eq!(b2.total_slashable_lp(), 1_000);

        // MOTE unbonding stays slashable; operator tranche hit first.
        let mut bm = b1;
        let unlock = bm.request_unbond(500, 10).unwrap();
        assert_eq!(unlock, 38);
        assert_eq!(bm.claim_matured(37), 0);
        assert_eq!(bm.total_slashable_mote(), 1_000);
        assert_eq!(bm.apply_mote_slash(200), 200);
        assert_eq!(bm.operator_mote, 0);
    }
}
