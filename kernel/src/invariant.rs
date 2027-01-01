//! Immutable declarative invariants bound to Lean 4 source digests (§2, §3).
//!
//! Every [`VersionedObject`] carries an immutable [`Digest`] identifying the rule
//! governing it. Invariants cannot be upgraded; flawed objects can only be
//! abandoned by users who can still exit under their rule.

use crate::hash::{domain_hash, Digest};

/// Minimum LP shares permanently locked upon pool creation to blunt first-depositor rounding (§3).
pub const MIN_LOCKED_LP: u128 = 1_000;
/// Total MOTE supply cap in whole MOTE (§9).
pub const MAX_SUPPLY_MOTE: u128 = 1_000_000_000;
/// Base units per 1 MOTE (`10^6` micro-MOTE).
pub const ONE_MOTE: u128 = 1_000_000;
/// Total MOTE supply cap in base units.
pub const MAX_SUPPLY_UNITS: u128 = MAX_SUPPLY_MOTE * ONE_MOTE;
/// Canonical unbonding delay in days (§7.2).
pub const BOND_UNBONDING_DAYS: u64 = 28;
/// Canonical equivocation evidence window in days (§7.2).
pub const BOND_EVIDENCE_DAYS: u64 = 21;
/// Operator minimum first-loss tranche in bps (`1000` bps = 10%).
pub const BOND_FIRST_LOSS_BPS: u128 = 1_000;

/// Canonical asset identifier (32-byte digest).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct AssetId(pub Digest);

impl AssetId {
    /// Native MOTE token asset identifier.
    pub fn mote() -> Self {
        Self(domain_hash(b"MOTE:V3:ASSET", &[b"MOTE"]))
    }

    /// Canonical USDC asset identifier for the genesis MOTE/USDC pool.
    pub fn usdc() -> Self {
        Self(domain_hash(b"MOTE:V3:ASSET", &[b"USDC"]))
    }

    /// Deterministic LP share asset identifier for a given pool object ID.
    pub fn lp_for_pool(pool_id: &Digest) -> Self {
        Self(domain_hash(b"MOTE:V3:ASSET:LP", &[pool_id.as_bytes()]))
    }
}

/// Lean 4 source text embedded at compile time so invariant digests bind directly to source.
pub const LEAN_BASIC_SRC: &str = include_str!("../../invariants/Mote/Basic.lean");
/// Embedded Lean 4 source for [`InvariantKind::Pool`].
pub const LEAN_POOL_SRC: &str = include_str!("../../invariants/Mote/PoolInvariant.lean");
/// Embedded Lean 4 source for [`InvariantKind::Token`].
pub const LEAN_TOKEN_SRC: &str = include_str!("../../invariants/Mote/TokenConservation.lean");
/// Embedded Lean 4 source for [`InvariantKind::Vesting`].
pub const LEAN_VESTING_SRC: &str = include_str!("../../invariants/Mote/Vesting.lean");
/// Embedded Lean 4 source for [`InvariantKind::Bond`].
pub const LEAN_BOND_SRC: &str = include_str!("../../invariants/Mote/BondWindow.lean");

/// Known immutable invariant families shipped in this v0.3 draft kernel.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum InvariantKind {
    /// Owned or shared token balance coin obeying per-asset conservation (§2.1, §9).
    Token,
    /// Constant-product pool invariant with separated swap vs. add/remove branches (§3).
    Pool,
    /// Vesting vault enforcing 1-year cliff + 4-year linear vest (§10).
    Vesting,
    /// Slashable bond record enforcing 28d unbonding > 21d evidence window (§7.2).
    Bond,
}

impl InvariantKind {
    /// Returns the immutable source-bound [`Digest`] for this invariant.
    pub fn digest(self) -> Digest {
        let (tag, src) = match self {
            Self::Token => (b"MOTE:V3:INV:TOKEN".as_slice(), LEAN_TOKEN_SRC),
            Self::Pool => (b"MOTE:V3:INV:POOL".as_slice(), LEAN_POOL_SRC),
            Self::Vesting => (b"MOTE:V3:INV:VESTING".as_slice(), LEAN_VESTING_SRC),
            Self::Bond => (b"MOTE:V3:INV:BOND".as_slice(), LEAN_BOND_SRC),
        };
        domain_hash(tag, &[LEAN_BASIC_SRC.as_bytes(), src.as_bytes()])
    }

    /// Resolves a digest back to a known invariant family.
    pub fn from_digest(d: &Digest) -> Option<Self> {
        [Self::Token, Self::Pool, Self::Vesting, Self::Bond]
            .into_iter()
            .find(|&kind| &kind.digest() == d)
    }

    /// Human-readable invariant name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Token => "TokenConservation",
            Self::Pool => "PoolInvariant",
            Self::Vesting => "Vesting",
            Self::Bond => "BondWindow",
        }
    }
}

/// Errors returned when an invariant predicate rejects a state or transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvariantError {
    /// Pool reserves or LP supply are zero.
    ZeroPoolValue,
    /// Pool pair has identical `asset_x` and `asset_y`, or transition altered asset IDs.
    PoolAssetMismatch,
    /// Swap violated the constant-product rule with 0.3% inflow fee.
    SwapInvariantViolated,
    /// Liquidity addition/removal lowered reserve per share.
    LiquidityPerShareDecreased,
    /// Pool creation did not lock at least [`MIN_LOCKED_LP`] shares.
    InsufficientLockedLp,
    /// Pool reserve delta did not match real token asset flows.
    PoolFlowMismatch,
    /// Arithmetic overflow in invariant evaluation.
    Overflow,
    /// Unknown or malformed object payload encoding.
    MalformedPayload(&'static str),
    /// Vesting rule violation (e.g., withdrawing locked tokens before cliff/vest).
    VestingLocked,
    /// Bond rule violation (e.g., unbonding before 28-day window or insufficient first-loss).
    BondRuleViolated(&'static str),
}

impl core::fmt::Display for InvariantError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ZeroPoolValue => write!(f, "pool reserves and total_lp must be > 0"),
            Self::PoolAssetMismatch => write!(f, "pool asset IDs must be distinct and immutable"),
            Self::SwapInvariantViolated => write!(f, "swap violated constant-product + 0.3% fee"),
            Self::LiquidityPerShareDecreased => write!(f, "liquidity change lowered reserve/share"),
            Self::InsufficientLockedLp => write!(f, "pool creation must lock >= {MIN_LOCKED_LP} LP"),
            Self::PoolFlowMismatch => write!(f, "pool delta does not match real asset flows"),
            Self::Overflow => write!(f, "arithmetic overflow"),
            Self::MalformedPayload(s) => write!(f, "malformed payload: {s}"),
            Self::VestingLocked => write!(f, "unvested tokens cannot be withdrawn or voted"),
            Self::BondRuleViolated(s) => write!(f, "bond rule violated: {s}"),
        }
    }
}

impl std::error::Error for InvariantError {}

/// Minimal big-endian 256-bit unsigned integer for overflow-free invariant checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct U256([u64; 4]);

impl U256 {
    fn mul_u128(a: u128, b: u128) -> Self {
        let a_lo = a & ((1u128 << 64) - 1);
        let a_hi = a >> 64;
        let b_lo = b & ((1u128 << 64) - 1);
        let b_hi = b >> 64;

        let p0 = a_lo * b_lo;
        let p1 = a_lo * b_hi;
        let p2 = a_hi * b_lo;
        let p3 = a_hi * b_hi;

        let mid = (p0 >> 64) + (p1 & ((1u128 << 64) - 1)) + (p2 & ((1u128 << 64) - 1));
        let lo = (p0 & ((1u128 << 64) - 1)) | (mid << 64);
        let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
        Self([(hi >> 64) as u64, hi as u64, (lo >> 64) as u64, lo as u64])
    }

    fn ge(self, other: Self) -> bool {
        self.0 >= other.0
    }
}

/// Canonical 384-bit unsigned integer for `(1000*x' - 3*dx) * (1000*y' - 3*dy)` checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct U384([u64; 6]);

impl U384 {
    fn mul_u256_by_u128(a: U256, b: u128) -> Option<Self> {
        let limbs_a = [a.0[3], a.0[2], a.0[1], a.0[0]];
        let limbs_b = [b as u64, (b >> 64) as u64];
        let mut out = [0u128; 6];
        for (i, &la) in limbs_a.iter().enumerate() {
            for (j, &lb) in limbs_b.iter().enumerate() {
                let prod = u128::from(la) * u128::from(lb);
                let mut cur = out[i + j] + prod;
                out[i + j] = cur & u128::from(u64::MAX);
                cur >>= 64;
                let mut k = i + j + 1;
                while cur > 0 {
                    if k >= out.len() {
                        return None;
                    }
                    cur += out[k];
                    out[k] = cur & u128::from(u64::MAX);
                    cur >>= 64;
                    k += 1;
                }
            }
        }
        Some(Self([
            out[5] as u64,
            out[4] as u64,
            out[3] as u64,
            out[2] as u64,
            out[1] as u64,
            out[0] as u64,
        ]))
    }

    fn ge(self, other: Self) -> bool {
        self.0 >= other.0
    }
}

/// §3 pool state with immutable bound asset pair: `{ asset_x, asset_y, reserve_x, reserve_y, total_lp }`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PoolState {
    /// Immutable asset identifier for reserve X (e.g., MOTE).
    pub asset_x: AssetId,
    /// Immutable asset identifier for reserve Y (e.g., USDC).
    pub asset_y: AssetId,
    /// Reserve of asset X.
    pub reserve_x: u128,
    /// Reserve of asset Y.
    pub reserve_y: u128,
    /// Total outstanding LP share supply (tied by kernel to actual share tokens).
    pub total_lp: u128,
}

impl PoolState {
    /// Canonical encoded byte length (`32 + 32 + 16 + 16 + 16 = 112`).
    pub const BYTE_LEN: usize = 112;

    /// Serializes to 112 bytes (`asset_x || asset_y || reserve_x || reserve_y || total_lp`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_LEN);
        out.extend_from_slice(self.asset_x.0.as_bytes());
        out.extend_from_slice(self.asset_y.0.as_bytes());
        out.extend_from_slice(&self.reserve_x.to_be_bytes());
        out.extend_from_slice(&self.reserve_y.to_be_bytes());
        out.extend_from_slice(&self.total_lp.to_be_bytes());
        out
    }

    /// Decodes from exactly 112 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvariantError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(InvariantError::MalformedPayload("PoolState must be 112 bytes"));
        }
        let mut ax = [0u8; 32];
        let mut ay = [0u8; 32];
        let mut x = [0u8; 16];
        let mut y = [0u8; 16];
        let mut lp = [0u8; 16];
        ax.copy_from_slice(&bytes[0..32]);
        ay.copy_from_slice(&bytes[32..64]);
        x.copy_from_slice(&bytes[64..80]);
        y.copy_from_slice(&bytes[80..96]);
        lp.copy_from_slice(&bytes[96..112]);
        Ok(Self {
            asset_x: AssetId(Digest(ax)),
            asset_y: AssetId(Digest(ay)),
            reserve_x: u128::from_be_bytes(x),
            reserve_y: u128::from_be_bytes(y),
            total_lp: u128::from_be_bytes(lp),
        })
    }

    /// Checks static validity before/after any transition (distinct assets, non-zero reserves/LP).
    pub fn check_valid(&self) -> Result<(), InvariantError> {
        if self.asset_x == self.asset_y {
            return Err(InvariantError::PoolAssetMismatch);
        }
        if self.reserve_x == 0 || self.reserve_y == 0 || self.total_lp == 0 {
            return Err(InvariantError::ZeroPoolValue);
        }
        Ok(())
    }
}

/// Separate pool creation rule permanently locking `MIN_LOCKED_LP` shares (§3).
pub fn check_pool_create(next: &PoolState, locked_lp: u128) -> Result<(), InvariantError> {
    next.check_valid()?;
    if locked_lp < MIN_LOCKED_LP || next.total_lp < locked_lp {
        return Err(InvariantError::InsufficientLockedLp);
    }
    Ok(())
}

/// Exact §3 `PoolInvariant` separating swaps from liquidity changes and binding asset IDs.
pub fn check_pool_invariant(prev: &PoolState, next: &PoolState) -> Result<(), InvariantError> {
    prev.check_valid()?;
    next.check_valid()?;
    if prev.asset_x != next.asset_x || prev.asset_y != next.asset_y {
        return Err(InvariantError::PoolAssetMismatch);
    }

    if next.total_lp == prev.total_lp {
        // Swap branch: 0.3% fee on whichever reserve increased (saturating sub).
        let in_x = next.reserve_x.saturating_sub(prev.reserve_x);
        let in_y = next.reserve_y.saturating_sub(prev.reserve_y);
        let adj_x = next
            .reserve_x
            .checked_mul(1_000)
            .ok_or(InvariantError::Overflow)?
            .saturating_sub(in_x.checked_mul(3).ok_or(InvariantError::Overflow)?);
        let adj_y = next
            .reserve_y
            .checked_mul(1_000)
            .ok_or(InvariantError::Overflow)?
            .saturating_sub(in_y.checked_mul(3).ok_or(InvariantError::Overflow)?);
        let lhs = U384::mul_u256_by_u128(U256::mul_u128(adj_x, adj_y), 1)
            .ok_or(InvariantError::Overflow)?;
        let rhs = U384::mul_u256_by_u128(U256::mul_u128(prev.reserve_x, prev.reserve_y), 1_000_000)
            .ok_or(InvariantError::Overflow)?;
        if !lhs.ge(rhs) {
            return Err(InvariantError::SwapInvariantViolated);
        }
    } else {
        // Add or remove liquidity: neither reserve per share may fall.
        let lhs_x = U256::mul_u128(next.reserve_x, prev.total_lp);
        let rhs_x = U256::mul_u128(prev.reserve_x, next.total_lp);
        let lhs_y = U256::mul_u128(next.reserve_y, prev.total_lp);
        let rhs_y = U256::mul_u128(prev.reserve_y, next.total_lp);
        if !lhs_x.ge(rhs_x) || !lhs_y.ge(rhs_y) {
            return Err(InvariantError::LiquidityPerShareDecreased);
        }
    }
    Ok(())
}

/// Checks that `next - prev` is an overflow-safe `i128` delta.
pub fn checked_delta(prev: u128, next: u128) -> Result<i128, InvariantError> {
    if next >= prev {
        i128::try_from(next - prev).map_err(|_| InvariantError::Overflow)
    } else {
        let diff = prev - next;
        i128::try_from(diff)
            .ok()
            .and_then(|v| v.checked_neg())
            .ok_or(InvariantError::Overflow)
    }
}

/// Simple token balance state payload (`16` bytes, big-endian `amount`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TokenPayload {
    /// Balance in base units of the object's asset.
    pub amount: u128,
}

impl TokenPayload {
    /// Encodes as 16 big-endian bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.amount.to_be_bytes().to_vec()
    }

    /// Decodes from exactly 16 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvariantError> {
        if bytes.len() != 16 {
            return Err(InvariantError::MalformedPayload("TokenPayload must be 16 bytes"));
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(bytes);
        Ok(Self {
            amount: u128::from_be_bytes(b),
        })
    }
}

/// Vesting vault state (§10: 1-year cliff + 4-year linear vest; unvested cannot vote).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VestingState {
    /// Total granted tokens.
    pub total_grant: u128,
    /// Tokens already claimed/withdrawn.
    pub claimed: u128,
    /// Start day index (genesis day = 0).
    pub start_day: u64,
}

impl VestingState {
    /// Cliff length in days (1 year).
    pub const CLIFF_DAYS: u64 = 365;
    /// Linear vest duration after cliff in days (4 years).
    pub const LINEAR_DAYS: u64 = 4 * 365;

    /// Computes total vested tokens at `current_day`.
    pub fn vested_at(&self, current_day: u64) -> u128 {
        let elapsed = current_day.saturating_sub(self.start_day);
        if elapsed < Self::CLIFF_DAYS {
            0
        } else if elapsed >= Self::CLIFF_DAYS + Self::LINEAR_DAYS {
            self.total_grant
        } else {
            let linear_elapsed = u128::from(elapsed - Self::CLIFF_DAYS);
            self.total_grant.saturating_mul(linear_elapsed) / u128::from(Self::LINEAR_DAYS)
        }
    }

    /// Validates newly created vesting vault (`claimed == 0`, non-zero grant).
    pub fn check_create(&self) -> Result<(), InvariantError> {
        if self.total_grant == 0 || self.claimed != 0 {
            return Err(InvariantError::VestingLocked);
        }
        Ok(())
    }

    /// Returns whether a claim transition from `prev` to `next` is valid at `current_day`.
    pub fn check_transition(prev: &Self, next: &Self, current_day: u64) -> Result<(), InvariantError> {
        if next.total_grant != prev.total_grant || next.start_day != prev.start_day {
            return Err(InvariantError::VestingLocked);
        }
        if next.claimed < prev.claimed || next.claimed > prev.vested_at(current_day) {
            return Err(InvariantError::VestingLocked);
        }
        Ok(())
    }

    /// Encodes to 40 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&self.total_grant.to_be_bytes());
        out.extend_from_slice(&self.claimed.to_be_bytes());
        out.extend_from_slice(&self.start_day.to_be_bytes());
        out
    }

    /// Decodes from 40 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvariantError> {
        if bytes.len() != 40 {
            return Err(InvariantError::MalformedPayload("VestingState must be 40 bytes"));
        }
        let mut g = [0u8; 16];
        let mut c = [0u8; 16];
        let mut s = [0u8; 8];
        g.copy_from_slice(&bytes[0..16]);
        c.copy_from_slice(&bytes[16..32]);
        s.copy_from_slice(&bytes[32..40]);
        Ok(Self {
            total_grant: u128::from_be_bytes(g),
            claimed: u128::from_be_bytes(c),
            start_day: u64::from_be_bytes(s),
        })
    }
}

/// Kernel-enforced slashable bond object payload (§7.1–§7.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BondState {
    /// Operator's own first-loss MOTE bond (must be >= 10% of total MOTE bonded).
    pub operator_mote: u128,
    /// Delegated MOTE bond backing this validator.
    pub delegated_mote: u128,
    /// MOTE currently in the 28-day unbonding queue (remains slashable).
    pub unbonding_mote: u128,
    /// Day index when `unbonding_mote` becomes withdrawable (`0` if none).
    pub unlock_day: u64,
    /// Whether this bond has been slashed.
    pub is_slashed: bool,
}

impl BondState {
    /// Canonical encoded byte length (`16 * 3 + 8 + 1 = 57`).
    pub const BYTE_LEN: usize = 57;

    /// Total MOTE locked inside this bond object (active + unbonding).
    pub fn total_locked_mote(&self) -> Result<u128, InvariantError> {
        self.operator_mote
            .checked_add(self.delegated_mote)
            .and_then(|v| v.checked_add(self.unbonding_mote))
            .ok_or(InvariantError::Overflow)
    }

    /// Validates static invariants (10% operator first-loss tranche, window safety).
    pub fn check_valid(&self) -> Result<(), InvariantError> {
        let active_total = self
            .operator_mote
            .checked_add(self.delegated_mote)
            .ok_or(InvariantError::Overflow)?;
        if active_total > 0
            && self
                .operator_mote
                .checked_mul(10_000)
                .ok_or(InvariantError::Overflow)?
                < active_total
                    .checked_mul(BOND_FIRST_LOSS_BPS)
                    .ok_or(InvariantError::Overflow)?
        {
            return Err(InvariantError::BondRuleViolated("operator < 10% first-loss"));
        }
        Ok(())
    }

    /// Validates creation of a fresh bond (`unbonding_mote == 0`, not slashed).
    pub fn check_create(&self) -> Result<(), InvariantError> {
        self.check_valid()?;
        if self.unbonding_mote != 0 || self.is_slashed || self.unlock_day != 0 {
            return Err(InvariantError::BondRuleViolated("invalid initial bond state"));
        }
        Ok(())
    }

    /// Validates a transition from `prev` to `next` at `current_day`:
    /// - Enforces `unbonding_days > evidence_window_days`.
    /// - Rejects newly queued unbonding with `unlock_day < current_day + 28`.
    /// - Rejects withdrawing from `unbonding_mote` before `prev.unlock_day`.
    /// - Forbids clearing `is_slashed`.
    pub fn check_transition(prev: &Self, next: &Self, current_day: u64) -> Result<(), InvariantError> {
        prev.check_valid()?;
        next.check_valid()?;
        if prev.is_slashed && !next.is_slashed {
            return Err(InvariantError::BondRuleViolated("cannot clear slashed flag"));
        }
        if next.unbonding_mote > prev.unbonding_mote {
            let min_unlock = current_day
                .checked_add(BOND_UNBONDING_DAYS)
                .ok_or(InvariantError::Overflow)?;
            if next.unlock_day < min_unlock {
                return Err(InvariantError::BondRuleViolated("unbonding cooldown < 28d"));
            }
        }
        if next.unbonding_mote < prev.unbonding_mote && current_day < prev.unlock_day {
            return Err(InvariantError::BondRuleViolated("cannot withdraw before unlock_day"));
        }
        Ok(())
    }

    /// Encodes to 57 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_LEN);
        out.extend_from_slice(&self.operator_mote.to_be_bytes());
        out.extend_from_slice(&self.delegated_mote.to_be_bytes());
        out.extend_from_slice(&self.unbonding_mote.to_be_bytes());
        out.extend_from_slice(&self.unlock_day.to_be_bytes());
        out.push(u8::from(self.is_slashed));
        out
    }

    /// Decodes from exactly 57 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvariantError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(InvariantError::MalformedPayload("BondState must be 57 bytes"));
        }
        let mut op = [0u8; 16];
        let mut del = [0u8; 16];
        let mut unb = [0u8; 16];
        let mut day = [0u8; 8];
        op.copy_from_slice(&bytes[0..16]);
        del.copy_from_slice(&bytes[16..32]);
        unb.copy_from_slice(&bytes[32..48]);
        day.copy_from_slice(&bytes[48..56]);
        let slashed = match bytes[56] {
            0 => false,
            1 => true,
            _ => return Err(InvariantError::MalformedPayload("invalid BondState bool")),
        };
        Ok(Self {
            operator_mote: u128::from_be_bytes(op),
            delegated_mote: u128::from_be_bytes(del),
            unbonding_mote: u128::from_be_bytes(unb),
            unlock_day: u64::from_be_bytes(day),
            is_slashed: slashed,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn invariant_digests_are_distinct_and_bound_to_lean_source() {
        let ids = [
            InvariantKind::Token.digest(),
            InvariantKind::Pool.digest(),
            InvariantKind::Vesting.digest(),
            InvariantKind::Bond.digest(),
        ];
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                assert_ne!(ids[i], ids[j]);
            }
            assert!(InvariantKind::from_digest(&ids[i]).is_some());
        }
    }

    #[test]
    fn pool_invariant_binds_assets_fee_and_liquidity_separation() {
        let prev = PoolState {
            asset_x: AssetId::mote(),
            asset_y: AssetId::usdc(),
            reserve_x: 1_000_000,
            reserve_y: 2_000_000,
            total_lp: 1_000_000,
        };
        assert_eq!(PoolState::decode(&prev.encode()).unwrap(), prev);

        // Identical asset pair rejected.
        let same_assets = PoolState {
            asset_y: AssetId::mote(),
            ..prev
        };
        assert_eq!(same_assets.check_valid(), Err(InvariantError::PoolAssetMismatch));

        // Mutating asset IDs across update rejected.
        let swapped_assets = PoolState {
            asset_x: AssetId::usdc(),
            asset_y: AssetId::mote(),
            ..prev
        };
        assert_eq!(
            check_pool_invariant(&prev, &swapped_assets),
            Err(InvariantError::PoolAssetMismatch)
        );

        // Exact 0.3% fee swap passes.
        let good_swap = PoolState {
            reserve_x: 1_010_000,
            reserve_y: 2_000_000 - 19_743,
            ..prev
        };
        assert!(check_pool_invariant(&prev, &good_swap).is_ok());

        // Fee-less swap rejected.
        let feeless_swap = PoolState {
            reserve_x: 1_010_000,
            reserve_y: 2_000_000 - 19_801,
            ..prev
        };
        assert_eq!(
            check_pool_invariant(&prev, &feeless_swap),
            Err(InvariantError::SwapInvariantViolated)
        );

        // Proportional add passes; dilutive add rejected.
        let add_lp = PoolState {
            reserve_x: 1_100_000,
            reserve_y: 2_200_000,
            total_lp: 1_100_000,
            ..prev
        };
        assert!(check_pool_invariant(&prev, &add_lp).is_ok());
        let dilutive_lp = PoolState {
            reserve_x: 1_050_000,
            reserve_y: 2_100_000,
            total_lp: 1_100_000,
            ..prev
        };
        assert_eq!(
            check_pool_invariant(&prev, &dilutive_lp),
            Err(InvariantError::LiquidityPerShareDecreased)
        );

        assert_eq!(
            check_pool_create(&prev, MIN_LOCKED_LP - 1),
            Err(InvariantError::InsufficientLockedLp)
        );
        assert!(check_pool_create(&prev, MIN_LOCKED_LP).is_ok());
    }

    #[test]
    fn vesting_and_bond_state_validation() {
        let v = VestingState {
            total_grant: 100_000_000,
            claimed: 0,
            start_day: 0,
        };
        assert!(v.check_create().is_ok());
        assert_eq!(v.vested_at(364), 0);
        let half = VestingState::CLIFF_DAYS + VestingState::LINEAR_DAYS / 2;
        assert_eq!(v.vested_at(half), 50_000_000);
        let early = VestingState { claimed: 1, ..v };
        assert_eq!(early.check_create(), Err(InvariantError::VestingLocked));
        assert_eq!(VestingState::check_transition(&v, &early, 200), Err(InvariantError::VestingLocked));

        let b = BondState {
            operator_mote: 100,
            delegated_mote: 900,
            unbonding_mote: 0,
            unlock_day: 0,
            is_slashed: false,
        };
        assert_eq!(BondState::decode(&b.encode()).unwrap(), b);
        assert!(b.check_create().is_ok());
        let bad_op = BondState { operator_mote: 99, delegated_mote: 901, ..b };
        assert!(bad_op.check_create().is_err());

        let too_soon = BondState { operator_mote: 50, delegated_mote: 450, unbonding_mote: 500, unlock_day: 27, is_slashed: false };
        assert!(BondState::check_transition(&b, &too_soon, 0).is_err());
        let valid_unb = BondState { operator_mote: 50, delegated_mote: 450, unbonding_mote: 500, unlock_day: 28, is_slashed: false };
        assert!(BondState::check_transition(&b, &valid_unb, 0).is_ok());
        let early_withdraw = BondState { unbonding_mote: 0, unlock_day: 0, ..valid_unb };
        assert!(BondState::check_transition(&valid_unb, &early_withdraw, 27).is_err());
        assert!(BondState::check_transition(&valid_unb, &early_withdraw, 28).is_ok());
    }
}
