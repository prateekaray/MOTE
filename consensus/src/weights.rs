//! Sybil-neutral Folder weighting `W_i = min(B_i, kappa * F_i)`, 70/20/10 base-fee split,
//! and deterministic fixed-point 90-day exponential decay.

use mote_kernel::hash::Digest;

/// Default protocol leverage cap (`kappa = 70`).
pub const DEFAULT_KAPPA: u128 = 70;

/// Fixed-point denominator (`10^9`) for deterministic cross-architecture decay math.
pub const DECAY_DENOM: u128 = 1_000_000_000;

/// Daily decay multiplier giving a 90-day half-life: `round(2^(-1/90) * 10^9)`.
pub const DAILY_DECAY_NUM: u128 = 992_327_946;

/// Consensus accounting state for a single Folder node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FolderState {
    /// Stable Folder identifier.
    pub id: Digest,
    /// Active slashable DeFi LP liquidity (`B_i`, 1-epoch withdrawal cooldown).
    pub lp_bond_b: u128,
    /// Exponentially decaying rolling 90-day burned base fees (`F_i`).
    pub burned_fee_f: u128,
    /// Cumulative missed epochs for liveness tracking.
    pub missed_epochs: u64,
    /// Whether this Folder has been slashed at least once.
    pub slashed: bool,
}

impl FolderState {
    /// Creates a new Folder state with zero missed epochs.
    pub fn new(id: Digest, lp_bond_b: u128, burned_fee_f: u128) -> Self {
        Self {
            id,
            lp_bond_b,
            burned_fee_f,
            missed_epochs: 0,
            slashed: false,
        }
    }

    /// Computes this Folder's Sybil-neutral consensus weight `W_i = min(B_i, kappa * F_i)`.
    pub fn weight(&self, kappa: u128) -> u128 {
        compute_weight(self.lp_bond_b, self.burned_fee_f, kappa)
    }

    /// Credits burned base fees from a newly folded STARK batch.
    pub fn credit_burned_fee(&mut self, total_fee: u128) -> FeeSplit {
        let split = compute_fee_split(total_fee);
        self.burned_fee_f = self.burned_fee_f.saturating_add(split.burned);
        split
    }

    /// Applies `epochs` of normal exponential fee-burn decay.
    pub fn apply_normal_decay(&mut self, epochs: u64) {
        self.burned_fee_f = decay_burned_fees(self.burned_fee_f, epochs, false);
    }
}

/// Computes Sybil-neutral consensus weight `W_i = min(B_i, kappa * F_i)`.
pub fn compute_weight(lp_bond_b: u128, burned_fee_f: u128, kappa: u128) -> u128 {
    let fee_cap = burned_fee_f.saturating_mul(kappa);
    lp_bond_b.min(fee_cap)
}

/// Exact zero-inflation base fee split (`70%` burned, `20%` LP security tip, `10%` Folder tip).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeSplit {
    /// Burned portion minting `F_i` for the folding Folder (absorbs rounding dust).
    pub burned: u128,
    /// Security tip allocated to active slashable DeFi LP liquidity.
    pub lp_tip: u128,
    /// Execution tip paid to the Folder.
    pub folder_tip: u128,
}

/// Computes `floor(a * b / denom)` without intermediate `u128` overflow (`denom > 0`).
pub(crate) fn mul_div_u128(a: u128, b: u128, denom: u128) -> u128 {
    if denom == 0 {
        return 0;
    }
    let prod = mote_kernel::predicate::u256_mul(a, b);
    let mut rem: u128 = 0;
    let mut q_lo: u128 = 0;
    for i in (0..128).rev() {
        let bit = (prod.hi >> i) & 1;
        let carry = rem >> 127;
        rem = (rem << 1) | bit;
        if carry != 0 || rem >= denom {
            rem = rem.wrapping_sub(denom);
        }
    }
    for i in (0..128).rev() {
        let bit = (prod.lo >> i) & 1;
        let carry = rem >> 127;
        rem = (rem << 1) | bit;
        if carry != 0 || rem >= denom {
            rem = rem.wrapping_sub(denom);
            q_lo |= 1u128 << i;
        }
    }
    q_lo
}

/// Splits `total_fee` with exact integer conservation (`burned + lp_tip + folder_tip == total_fee`).
///
/// Rounds `burned` (70%) and `folder_tip` (10%) down and routes rounding dust to `lp_tip` (20%+)
/// so fee-splitting cannot artificially inflate Folder consensus weight `F_i`.
pub fn compute_fee_split(total_fee: u128) -> FeeSplit {
    let burned = mul_div_u128(total_fee, 70, 100);
    let folder_tip = mul_div_u128(total_fee, 10, 100);
    let lp_tip = total_fee.saturating_sub(burned).saturating_sub(folder_tip);
    FeeSplit {
        burned,
        lp_tip,
        folder_tip,
    }
}

/// Applies deterministic fixed-point exponential decay to `burned_fee_f`.
///
/// When `accelerated_liveness_penalty` is `true`, decay runs at `4x` the normal rate per epoch.
/// Uses O(log n) binary exponentiation and 256-bit arithmetic to avoid overflow and loop DoS.
pub fn decay_burned_fees(
    mut burned_fee_f: u128,
    epochs: u64,
    accelerated_liveness_penalty: bool,
) -> u128 {
    let mut exp = if accelerated_liveness_penalty {
        epochs.saturating_mul(4)
    } else {
        epochs
    };
    let mut base = DAILY_DECAY_NUM;
    let mut factor = DECAY_DENOM;
    while exp > 0 {
        if exp & 1 == 1 {
            factor = mul_div_u128(factor, base, DECAY_DENOM);
        }
        exp >>= 1;
        if exp > 0 {
            base = mul_div_u128(base, base, DECAY_DENOM);
        }
    }
    burned_fee_f = mul_div_u128(burned_fee_f, factor, DECAY_DENOM);
    burned_fee_f
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sybil_neutrality_exact_proportional_and_uneven_split() {
        let total_b: u128 = 7_000_000;
        let total_f: u128 = 100_000;
        let combined = compute_weight(total_b, total_f, DEFAULT_KAPPA);
        assert_eq!(combined, 7_000_000);

        // Equal split across m = 10 nodes (evenly divisible) gives identical total weight.
        let m: u128 = 10;
        let split_sum: u128 = (0..m)
            .map(|_| compute_weight(total_b / m, total_f / m, DEFAULT_KAPPA))
            .sum();
        assert_eq!(split_sum, combined);

        // Non-dividing split across m = 7 nodes is strictly <= combined (floor dust never helps).
        let m7: u128 = 7;
        let split7: u128 = (0..m7)
            .map(|_| compute_weight(total_b / m7, total_f / m7, DEFAULT_KAPPA))
            .sum();
        assert!(split7 <= combined);

        // Uneven adversarial split can NEVER increase total weight (strictly <= combined).
        let uneven = compute_weight(6_000_000, 10_000, DEFAULT_KAPPA)
            + compute_weight(1_000_000, 90_000, DEFAULT_KAPPA);
        assert!(uneven < combined);
        assert_eq!(uneven, 700_000 + 1_000_000);
    }

    #[test]
    fn fee_split_conserves_exact_total() {
        for fee in [0u128, 1, 3, 7, 10, 99, 100, 1_234_567, 10_000_000_001] {
            let s = compute_fee_split(fee);
            assert_eq!(s.burned + s.lp_tip + s.folder_tip, fee);
        }
        let s100 = compute_fee_split(100);
        assert_eq!(s100.burned, 70);
        assert_eq!(s100.lp_tip, 20);
        assert_eq!(s100.folder_tip, 10);
        // Dust from small fees goes to lp_tip (never inflating F_i above 70%).
        let s4 = compute_fee_split(4);
        assert_eq!(s4.burned, 2);
        assert_eq!(s4.folder_tip, 0);
        assert_eq!(s4.lp_tip, 2);
    }

    #[test]
    fn exponential_90_day_half_life() {
        let initial: u128 = 1_000_000_000;
        let after_90 = decay_burned_fees(initial, 90, false);
        // Should be very close to 500_000_000 (within 0.1%).
        let diff = after_90.abs_diff(500_000_000);
        assert!(diff < 1_000_000, "after_90={after_90}");

        // 4x accelerated liveness decay over 90 epochs ≈ (1/2)^4 = 1/16.
        let after_90_acc = decay_burned_fees(initial, 90, true);
        let expected_acc = 62_500_000u128;
        assert!(after_90_acc.abs_diff(expected_acc) < 1_000_000);

        // Overflow-safe fee split at u128::MAX (no saturating_mul clamping distortion).
        let big = compute_fee_split(u128::MAX);
        assert_eq!(big.burned + big.lp_tip + big.folder_tip, u128::MAX);
        assert!(big.lp_tip > u128::MAX / 10);
        assert!(big.folder_tip > u128::MAX / 20);

        // Huge epoch count terminates immediately via O(log n) binary exponentiation.
        assert_eq!(decay_burned_fees(initial, 1_000_000, true), 0);
    }
}
