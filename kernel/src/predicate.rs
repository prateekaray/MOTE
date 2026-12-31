//! Deterministic algebraic invariant predicates mirroring the Lean 4 specifications.
//!
//! Each invariant has a canonical numeric [`InvariantId`], deterministic binary encoding,
//! and strict overflow-free predicate evaluation using exact `U256` arithmetic where needed.

use std::fmt;

use crate::hash::{domain_hash, Digest};

/// Minimum cooldown epochs before an unbonding LP bond can finalize withdrawal.
pub const COOLDOWN_EPOCHS: u64 = 1;

/// Basis-points denominator (`100% = 10_000 bps`).
pub const BPS_DENOM: u128 = 10_000;

/// Registered invariant predicates compiled from `invariants/Mote/*.lean`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u32)]
pub enum InvariantId {
    /// `Mote.TokenConservation`: zero-inflation token transfers.
    TokenConservation = 1,
    /// `Mote.AmmConstantProduct`: constant-product AMM `x' * y' >= x * y` and no-drain rule.
    AmmConstantProduct = 2,
    /// `Mote.LpCooldownBond`: productive LP liquidity bond with 1-epoch cooldown.
    LpCooldownBond = 3,
    /// Recursive block-folding consistency step produced by Folders.
    FoldingStep = 4,
}

impl InvariantId {
    /// Returns the numeric protocol identifier.
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// Parses a numeric identifier.
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::TokenConservation),
            2 => Some(Self::AmmConstantProduct),
            3 => Some(Self::LpCooldownBond),
            4 => Some(Self::FoldingStep),
            _ => None,
        }
    }

    /// Canonical 32-byte digest binding this invariant to its Lean 4 source bytes (`MOTE:INV:V2`).
    ///
    /// Changing any byte of the corresponding `invariants/Mote/*.lean` file changes this digest.
    /// `FoldingStep` has no standalone Lean 4 spec and hashes its versioned protocol label.
    pub fn digest(self) -> Digest {
        let source_bytes: &[u8] = match self {
            Self::TokenConservation => include_bytes!("../../invariants/Mote/TokenConservation.lean"),
            Self::AmmConstantProduct => {
                include_bytes!("../../invariants/Mote/AmmConstantProduct.lean")
            }
            Self::LpCooldownBond => include_bytes!("../../invariants/Mote/LpCooldownBond.lean"),
            Self::FoldingStep => b"Mote.FoldingStep.v2",
        };
        domain_hash(b"MOTE:INV:V2", &[&self.as_u32().to_le_bytes(), source_bytes])
    }

    /// Human-readable invariant name.
    pub fn name(self) -> &'static str {
        match self {
            Self::TokenConservation => "TokenConservation",
            Self::AmmConstantProduct => "AmmConstantProduct",
            Self::LpCooldownBond => "LpCooldownBond",
            Self::FoldingStep => "FoldingStep",
        }
    }
}

/// Errors produced when decoding or checking an invariant predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PredicateError {
    /// Serialized state payload had an unexpected byte length or invalid tag.
    MalformedPayload(&'static str),
    /// Arithmetic overflow during invariant evaluation.
    ArithmeticOverflow,
    /// Token supply conservation invariant was violated.
    SupplyViolation(&'static str),
    /// AMM constant-product or no-drain invariant was violated.
    AmmViolation(&'static str),
    /// LP cooldown bond invariant was violated.
    CooldownViolation(&'static str),
    /// Transition payload variant did not match the declared `InvariantId`.
    InvariantMismatch,
}

impl fmt::Display for PredicateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedPayload(msg) => write!(f, "malformed payload: {msg}"),
            Self::ArithmeticOverflow => write!(f, "arithmetic overflow in predicate"),
            Self::SupplyViolation(msg) => write!(f, "token conservation violation: {msg}"),
            Self::AmmViolation(msg) => write!(f, "AMM constant-product violation: {msg}"),
            Self::CooldownViolation(msg) => write!(f, "LP cooldown bond violation: {msg}"),
            Self::InvariantMismatch => write!(f, "transition payload does not match invariant id"),
        }
    }
}

impl std::error::Error for PredicateError {}

/// Exact unsigned 256-bit integer `(lo, hi)` for overflow-free `u128 * u128` comparisons.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct U256 {
    /// Least significant 128 bits.
    pub lo: u128,
    /// Most significant 128 bits.
    pub hi: u128,
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.hi.cmp(&other.hi).then_with(|| self.lo.cmp(&other.lo))
    }
}

/// Computes exact 256-bit product `a * b`.
pub fn u256_mul(a: u128, b: u128) -> U256 {
    let a_lo = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a_hi = a >> 64;
    let b_lo = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
    let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | ((mid & 0xFFFF_FFFF_FFFF_FFFF) << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    U256 { lo, hi }
}

/// Splits a `U256` into 8 little-endian `u32` limbs.
pub fn u256_to_u32_limbs(v: U256) -> [u32; 8] {
    [
        v.lo as u32,
        (v.lo >> 32) as u32,
        (v.lo >> 64) as u32,
        (v.lo >> 96) as u32,
        v.hi as u32,
        (v.hi >> 32) as u32,
        (v.hi >> 64) as u32,
        (v.hi >> 96) as u32,
    ]
}

/// Subtracts `rhs` from `lhs`, returning `None` if `lhs < rhs`.
pub fn u256_checked_sub(lhs: U256, rhs: U256) -> Option<U256> {
    let (lo, borrow) = lhs.lo.overflowing_sub(rhs.lo);
    let (hi1, underflow1) = lhs.hi.overflowing_sub(rhs.hi);
    let (hi, underflow2) = hi1.overflowing_sub(u128::from(borrow));
    if underflow1 || underflow2 {
        None
    } else {
        Some(U256 { lo, hi })
    }
}

/// State payload for `Mote.TokenConservation`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TokenState {
    /// Sender / account A balance.
    pub balance_a: u128,
    /// Recipient / account B balance.
    pub balance_b: u128,
    /// Total tracked token supply.
    pub total_supply: u128,
}

impl TokenState {
    /// Encoded payload byte size (`3 * 16 = 48`).
    pub const ENCODED_LEN: usize = 48;

    /// Canonical little-endian encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.balance_a.to_le_bytes());
        out.extend_from_slice(&self.balance_b.to_le_bytes());
        out.extend_from_slice(&self.total_supply.to_le_bytes());
        out
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, PredicateError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(PredicateError::MalformedPayload(
                "TokenState must be 48 bytes",
            ));
        }
        let balance_a = read_u128(&bytes[0..16])?;
        let balance_b = read_u128(&bytes[16..32])?;
        let total_supply = read_u128(&bytes[32..48])?;
        Ok(Self {
            balance_a,
            balance_b,
            total_supply,
        })
    }

    /// Checks `balance_a + balance_b == total_supply`.
    pub fn is_balanced(&self) -> bool {
        self.balance_a
            .checked_add(self.balance_b)
            .map(|s| s == self.total_supply)
            .unwrap_or(false)
    }
}

/// Verifies `validTokenTransfer` / `validTokenTransferWithBurn`.
pub fn check_token_conservation(
    prior: &TokenState,
    next: &TokenState,
    fee_burned: u128,
) -> Result<u128, PredicateError> {
    if !prior.is_balanced() {
        return Err(PredicateError::SupplyViolation("prior state unbalanced"));
    }
    if !next.is_balanced() {
        return Err(PredicateError::SupplyViolation("next state unbalanced"));
    }
    let expected_supply = prior
        .total_supply
        .checked_sub(fee_burned)
        .ok_or(PredicateError::SupplyViolation(
            "fee burned exceeds total supply",
        ))?;
    if next.total_supply != expected_supply {
        return Err(PredicateError::SupplyViolation(
            "total supply changed unexpectedly (inflation or unaccounted burn)",
        ));
    }
    if next.balance_b < prior.balance_b {
        return Err(PredicateError::SupplyViolation(
            "recipient balance decreased in transfer",
        ));
    }
    let amount = next.balance_b - prior.balance_b;
    let debit = amount
        .checked_add(fee_burned)
        .ok_or(PredicateError::ArithmeticOverflow)?;
    let expected_a = prior
        .balance_a
        .checked_sub(debit)
        .ok_or(PredicateError::SupplyViolation("insufficient balance"))?;
    if next.balance_a != expected_a {
        return Err(PredicateError::SupplyViolation(
            "sender balance delta does not match transfer + burn",
        ));
    }
    Ok(amount)
}

/// State payload for `Mote.AmmConstantProduct`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AmmPoolState {
    /// Reserve of asset X.
    pub reserve_x: u128,
    /// Reserve of asset Y.
    pub reserve_y: u128,
    /// Swap fee in basis points (`< 10_000`).
    pub fee_bps: u16,
    /// Total outstanding LP shares.
    pub lp_shares: u128,
}

impl AmmPoolState {
    /// Encoded payload byte size (`16 + 16 + 2 + 16 = 50`).
    pub const ENCODED_LEN: usize = 50;

    /// Canonical little-endian encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.reserve_x.to_le_bytes());
        out.extend_from_slice(&self.reserve_y.to_le_bytes());
        out.extend_from_slice(&self.fee_bps.to_le_bytes());
        out.extend_from_slice(&self.lp_shares.to_le_bytes());
        out
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, PredicateError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(PredicateError::MalformedPayload(
                "AmmPoolState must be 50 bytes",
            ));
        }
        let reserve_x = read_u128(&bytes[0..16])?;
        let reserve_y = read_u128(&bytes[16..32])?;
        let fee_bps = u16::from_le_bytes([bytes[32], bytes[33]]);
        let lp_shares = read_u128(&bytes[34..50])?;
        Ok(Self {
            reserve_x,
            reserve_y,
            fee_bps,
            lp_shares,
        })
    }

    /// Exact 256-bit constant product `k = reserve_x * reserve_y`.
    pub fn k(&self) -> U256 {
        u256_mul(self.reserve_x, self.reserve_y)
    }
}

/// Verifies `validAmmSwap` (and optional fee-adjusted X→Y swap check when `dx_in > 0`).
pub fn check_amm_constant_product(
    prior: &AmmPoolState,
    next: &AmmPoolState,
    dx_in: u128,
) -> Result<U256, PredicateError> {
    if prior.reserve_x == 0 || prior.reserve_y == 0 {
        return Err(PredicateError::AmmViolation(
            "prior reserve is zero (pool drained)",
        ));
    }
    if next.reserve_x == 0 || next.reserve_y == 0 {
        return Err(PredicateError::AmmViolation(
            "next reserve is zero (drain forbidden)",
        ));
    }
    if u128::from(prior.fee_bps) >= BPS_DENOM || next.fee_bps != prior.fee_bps {
        return Err(PredicateError::AmmViolation("invalid or mutated fee_bps"));
    }
    if next.lp_shares != prior.lp_shares {
        return Err(PredicateError::AmmViolation(
            "LP shares cannot mutate during a swap",
        ));
    }
    let k_prior = prior.k();
    let k_next = next.k();
    if k_next < k_prior {
        return Err(PredicateError::AmmViolation(
            "constant product decreased: x' * y' < x * y",
        ));
    }
    // Exact 384-bit comparison without spurious U256 overflow:
    // (delta_in * next_out) * (10000 - fee_bps) >= (res_in * (res_out - next_out)) * 10000
    let fee_factor = BPS_DENOM - u128::from(prior.fee_bps);
    let check_fee_adjusted = |res_in: u128,
                              res_out: u128,
                              delta_in: u128,
                              next_out: u128|
     -> Result<(), PredicateError> {
        let delta_out = res_out
            .checked_sub(next_out)
            .ok_or(PredicateError::AmmViolation("invalid swap direction"))?;
        if delta_out == 0 {
            return Ok(());
        }
        let d_in_out = u256_mul(delta_in, next_out);
        let d_out_in = u256_mul(res_in, delta_out);
        let lhs = u256_mul_u128_exact(d_in_out, fee_factor);
        let rhs = u256_mul_u128_exact(d_out_in, BPS_DENOM);
        if u384_lt(lhs, rhs) {
            return Err(PredicateError::AmmViolation(
                "swap underpaid required LP fee",
            ));
        }
        Ok(())
    };

    if dx_in > 0 {
        let expected_x = prior
            .reserve_x
            .checked_add(dx_in)
            .ok_or(PredicateError::ArithmeticOverflow)?;
        if next.reserve_x != expected_x || next.reserve_y > prior.reserve_y {
            return Err(PredicateError::AmmViolation(
                "reserves inconsistent with declared dx_in swap",
            ));
        }
        check_fee_adjusted(prior.reserve_x, prior.reserve_y, dx_in, next.reserve_y)?;
    } else if next.reserve_y < prior.reserve_y {
        // Prevent bypassing fee_bps on X->Y swaps by passing dx_in = 0.
        let inferred_dx = next
            .reserve_x
            .checked_sub(prior.reserve_x)
            .ok_or(PredicateError::AmmViolation(
                "constant product cannot decrease reserves on both sides",
            ))?;
        check_fee_adjusted(prior.reserve_x, prior.reserve_y, inferred_dx, next.reserve_y)?;
    } else if next.reserve_x < prior.reserve_x {
        // Enforce symmetric fee adjustment on Y->X swaps.
        let inferred_dy = next
            .reserve_y
            .checked_sub(prior.reserve_y)
            .ok_or(PredicateError::AmmViolation(
                "constant product cannot decrease reserves on both sides",
            ))?;
        check_fee_adjusted(prior.reserve_y, prior.reserve_x, inferred_dy, next.reserve_x)?;
    }
    u256_checked_sub(k_next, k_prior).ok_or(PredicateError::ArithmeticOverflow)
}

/// Multiplies a `U256` by a `u128` returning an exact little-endian 384-bit limb array `[w0, w1, w2]`.
fn u256_mul_u128_exact(v: U256, s: u128) -> [u128; 3] {
    let lo_prod = u256_mul(v.lo, s);
    let hi_prod = u256_mul(v.hi, s);
    let (w1, carry) = lo_prod.hi.overflowing_add(hi_prod.lo);
    let w2 = hi_prod.hi + u128::from(carry);
    [lo_prod.lo, w1, w2]
}

/// Returns `true` iff little-endian 384-bit integer `a < b`.
fn u384_lt(a: [u128; 3], b: [u128; 3]) -> bool {
    if a[2] != b[2] {
        return a[2] < b[2];
    }
    if a[1] != b[1] {
        return a[1] < b[1];
    }
    a[0] < b[0]
}

/// Permitted action for `Mote.LpCooldownBond`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LpBondAction {
    /// Add productive DeFi LP liquidity to the active bond.
    Deposit(u128),
    /// Move liquidity from active bond into 1-epoch cooldown queue.
    RequestUnbond(u128),
    /// Withdraw unbonding liquidity after cooldown elapses (forbidden if slashed).
    FinalizeUnbond(u128),
    /// Apply automated slashing penalty to slashable liquidity.
    Slash(u128),
}

impl LpBondAction {
    /// Action discriminant tag used in STARK public metadata.
    pub fn tag(self) -> u64 {
        match self {
            Self::Deposit(_) => 1,
            Self::RequestUnbond(_) => 2,
            Self::FinalizeUnbond(_) => 3,
            Self::Slash(_) => 4,
        }
    }

    /// Operand amount associated with this action.
    pub fn amount(self) -> u128 {
        match self {
            Self::Deposit(a)
            | Self::RequestUnbond(a)
            | Self::FinalizeUnbond(a)
            | Self::Slash(a) => a,
        }
    }
}

/// State payload for `Mote.LpCooldownBond`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LpBondState {
    /// Active slashable LP bond liquidity (`B_i`).
    pub active_bond: u128,
    /// Liquidity currently locked in the 1-epoch unbonding cooldown.
    pub unbonding_amount: u128,
    /// Earliest epoch at which `unbonding_amount` can finalize exit.
    pub unlock_epoch: u64,
    /// Current protocol epoch.
    pub current_epoch: u64,
    /// Whether this bond has been locked by a slashing event.
    pub is_slashed: bool,
}

impl LpBondState {
    /// Encoded payload byte size (`16 + 16 + 8 + 8 + 1 = 49`).
    pub const ENCODED_LEN: usize = 49;

    /// Canonical little-endian encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.active_bond.to_le_bytes());
        out.extend_from_slice(&self.unbonding_amount.to_le_bytes());
        out.extend_from_slice(&self.unlock_epoch.to_le_bytes());
        out.extend_from_slice(&self.current_epoch.to_le_bytes());
        out.push(u8::from(self.is_slashed));
        out
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, PredicateError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(PredicateError::MalformedPayload(
                "LpBondState must be 49 bytes",
            ));
        }
        let active_bond = read_u128(&bytes[0..16])?;
        let unbonding_amount = read_u128(&bytes[16..32])?;
        let unlock_epoch = u64::from_le_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        let current_epoch = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        let is_slashed = match bytes[48] {
            0 => false,
            1 => true,
            _ => {
                return Err(PredicateError::MalformedPayload(
                    "invalid boolean byte for is_slashed",
                ));
            }
        };
        Ok(Self {
            active_bond,
            unbonding_amount,
            unlock_epoch,
            current_epoch,
            is_slashed,
        })
    }

    /// Total liquidity exposed to slashing (`active_bond + unbonding_amount`).
    pub fn total_slashable(&self) -> Result<u128, PredicateError> {
        self.active_bond
            .checked_add(self.unbonding_amount)
            .ok_or(PredicateError::ArithmeticOverflow)
    }
}

/// Verifies `validLpBondTransition` mirroring `Mote/LpCooldownBond.lean`.
pub fn check_lp_cooldown_bond(
    prior: &LpBondState,
    next: &LpBondState,
    action: LpBondAction,
) -> Result<(), PredicateError> {
    if next.current_epoch < prior.current_epoch {
        return Err(PredicateError::CooldownViolation("epoch cannot move backwards"));
    }
    match action {
        LpBondAction::Deposit(amount) => {
            let expected_active = prior
                .active_bond
                .checked_add(amount)
                .ok_or(PredicateError::ArithmeticOverflow)?;
            if next.active_bond != expected_active
                || next.unbonding_amount != prior.unbonding_amount
                || next.unlock_epoch != prior.unlock_epoch
                || next.is_slashed != prior.is_slashed
            {
                return Err(PredicateError::CooldownViolation("invalid deposit transition"));
            }
            // Ensure active_bond + unbonding_amount stays slashable without u128 overflow.
            let _ = next.total_slashable()?;
            Ok(())
        }
        LpBondAction::RequestUnbond(amount) => {
            let expected_active = prior
                .active_bond
                .checked_sub(amount)
                .ok_or(PredicateError::CooldownViolation(
                    "unbond request exceeds active bond",
                ))?;
            let expected_unbonding = prior
                .unbonding_amount
                .checked_add(amount)
                .ok_or(PredicateError::ArithmeticOverflow)?;
            let required_unlock = if amount == 0 {
                prior.unlock_epoch
            } else {
                let min_unlock = prior
                    .current_epoch
                    .checked_add(COOLDOWN_EPOCHS)
                    .ok_or(PredicateError::ArithmeticOverflow)?;
                prior.unlock_epoch.max(min_unlock)
            };
            if next.active_bond != expected_active
                || next.unbonding_amount != expected_unbonding
                || next.unlock_epoch != required_unlock
                || next.is_slashed != prior.is_slashed
            {
                return Err(PredicateError::CooldownViolation(
                    "request unbond must enforce 1-epoch cooldown and preserve slashable total",
                ));
            }
            Ok(())
        }
        LpBondAction::FinalizeUnbond(amount) => {
            if prior.is_slashed || next.is_slashed {
                return Err(PredicateError::CooldownViolation(
                    "slashed bond cannot finalize withdrawal",
                ));
            }
            if prior.current_epoch < prior.unlock_epoch {
                return Err(PredicateError::CooldownViolation(
                    "cooldown epoch has not elapsed yet",
                ));
            }
            let expected_unbonding = prior
                .unbonding_amount
                .checked_sub(amount)
                .ok_or(PredicateError::CooldownViolation(
                    "withdrawal exceeds unbonding amount",
                ))?;
            if next.active_bond != prior.active_bond
                || next.unbonding_amount != expected_unbonding
                || next.unlock_epoch != prior.unlock_epoch
            {
                return Err(PredicateError::CooldownViolation(
                    "invalid finalize-unbond transition",
                ));
            }
            Ok(())
        }
        LpBondAction::Slash(slash_amount) => {
            if slash_amount == 0 {
                return Err(PredicateError::CooldownViolation(
                    "slash amount must be positive",
                ));
            }
            let prior_total = prior.total_slashable()?;
            let next_total = next.total_slashable()?;
            let expected_next = prior_total
                .checked_sub(slash_amount)
                .ok_or(PredicateError::CooldownViolation(
                    "slash amount exceeds total slashable bond",
                ))?;
            if next_total != expected_next
                || !next.is_slashed
                || next.unlock_epoch != prior.unlock_epoch
                || next.active_bond > prior.active_bond
                || next.unbonding_amount > prior.unbonding_amount
            {
                return Err(PredicateError::CooldownViolation(
                    "invalid slash transition accounting",
                ));
            }
            Ok(())
        }
    }
}

/// Typed transition payload verified by a predicate and bound into a STARK proof.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransitionPayload {
    /// Zero-inflation token transfer with optional fee burn.
    Token {
        /// Prior token state.
        prior: TokenState,
        /// Next token state.
        next: TokenState,
        /// Fee permanently burned (zero for standard transfer).
        fee_burned: u128,
    },
    /// Constant-product AMM swap (`dx_in = 0` checks raw `x'*y' >= x*y`; `dx_in > 0` also checks fee).
    AmmSwap {
        /// Prior pool state.
        prior: AmmPoolState,
        /// Next pool state.
        next: AmmPoolState,
        /// Optional declared X input amount for fee-adjusted swap verification.
        dx_in: u128,
    },
    /// Productive LP cooldown bond transition.
    LpBond {
        /// Prior bond state.
        prior: LpBondState,
        /// Next bond state.
        next: LpBondState,
        /// Transition action.
        action: LpBondAction,
    },
}

impl TransitionPayload {
    /// Returns the governing [`InvariantId`].
    pub fn invariant_id(&self) -> InvariantId {
        match self {
            Self::Token { .. } => InvariantId::TokenConservation,
            Self::AmmSwap { .. } => InvariantId::AmmConstantProduct,
            Self::LpBond { .. } => InvariantId::LpCooldownBond,
        }
    }

    /// Evaluates the exact deterministic predicate rule.
    pub fn check(&self) -> Result<(), PredicateError> {
        match self {
            Self::Token {
                prior,
                next,
                fee_burned,
            } => {
                check_token_conservation(prior, next, *fee_burned)?;
                Ok(())
            }
            Self::AmmSwap { prior, next, dx_in } => {
                check_amm_constant_product(prior, next, *dx_in)?;
                Ok(())
            }
            Self::LpBond {
                prior,
                next,
                action,
            } => check_lp_cooldown_bond(prior, next, *action),
        }
    }
}

fn read_u128(slice: &[u8]) -> Result<u128, PredicateError> {
    let arr: [u8; 16] = slice
        .try_into()
        .map_err(|_| PredicateError::MalformedPayload("failed reading u128"))?;
    Ok(u128::from_le_bytes(arr))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn token_conservation_positive_and_negative() {
        let prior = TokenState {
            balance_a: 1_000,
            balance_b: 500,
            total_supply: 1_500,
        };
        let valid_next = TokenState {
            balance_a: 700,
            balance_b: 800,
            total_supply: 1_500,
        };
        assert_eq!(check_token_conservation(&prior, &valid_next, 0), Ok(300));

        // Fee burn reduces supply strictly.
        let burn_next = TokenState {
            balance_a: 690,
            balance_b: 800,
            total_supply: 1_490,
        };
        assert_eq!(check_token_conservation(&prior, &burn_next, 10), Ok(300));

        // Inflation must be rejected.
        let inflated = TokenState {
            balance_a: 1_000,
            balance_b: 600,
            total_supply: 1_600,
        };
        assert!(check_token_conservation(&prior, &inflated, 0).is_err());
    }

    #[test]
    fn amm_constant_product_positive_and_negative() {
        let prior = AmmPoolState {
            reserve_x: 1_000_000,
            reserve_y: 2_000_000,
            fee_bps: 30,
            lp_shares: 10_000,
        };
        // Swap dx = 100_000 in, effective = 99_700, expected dy <= 181_322.
        let valid_next = AmmPoolState {
            reserve_x: 1_100_000,
            reserve_y: 1_818_678,
            fee_bps: 30,
            lp_shares: 10_000,
        };
        assert!(check_amm_constant_product(&prior, &valid_next, 100_000).is_ok());

        // Violate x' * y' >= x * y.
        let drained_k = AmmPoolState {
            reserve_x: 1_100_000,
            reserve_y: 1_800_000,
            fee_bps: 30,
            lp_shares: 10_000,
        };
        assert!(check_amm_constant_product(&prior, &drained_k, 0).is_err());

        // Complete reserve drain forbidden.
        let zero_y = AmmPoolState {
            reserve_x: 1_000_000_000,
            reserve_y: 0,
            fee_bps: 30,
            lp_shares: 10_000,
        };
        assert!(check_amm_constant_product(&prior, &zero_y, 0).is_err());
    }

    #[test]
    fn amm_u256_prevents_overflow() {
        let big = 1u128 << 100;
        let prior = AmmPoolState {
            reserve_x: big,
            reserve_y: big,
            fee_bps: 30,
            lp_shares: 1,
        };
        let next = AmmPoolState {
            reserve_x: big + 1,
            reserve_y: big,
            fee_bps: 30,
            lp_shares: 1,
        };
        assert!(check_amm_constant_product(&prior, &next, 0).is_ok());
        let bad = AmmPoolState {
            reserve_x: big,
            reserve_y: big - 1,
            fee_bps: 30,
            lp_shares: 1,
        };
        assert!(check_amm_constant_product(&prior, &bad, 0).is_err());
    }

    #[test]
    fn lp_cooldown_bond_prevents_instant_flight() {
        let prior = LpBondState {
            active_bond: 1_000,
            unbonding_amount: 0,
            unlock_epoch: 0,
            current_epoch: 5,
            is_slashed: false,
        };
        // Attempting to request unbond with unlock_epoch == current_epoch fails.
        let bad_req = LpBondState {
            active_bond: 500,
            unbonding_amount: 500,
            unlock_epoch: 5,
            current_epoch: 5,
            is_slashed: false,
        };
        assert!(check_lp_cooldown_bond(&prior, &bad_req, LpBondAction::RequestUnbond(500)).is_err());

        // Proper 1-epoch cooldown succeeds.
        let mid = LpBondState {
            active_bond: 500,
            unbonding_amount: 500,
            unlock_epoch: 6,
            current_epoch: 5,
            is_slashed: false,
        };
        assert!(check_lp_cooldown_bond(&prior, &mid, LpBondAction::RequestUnbond(500)).is_ok());

        // Finalizing in same epoch fails.
        let premature_exit = LpBondState {
            active_bond: 500,
            unbonding_amount: 0,
            unlock_epoch: 6,
            current_epoch: 5,
            is_slashed: false,
        };
        assert!(check_lp_cooldown_bond(&mid, &premature_exit, LpBondAction::FinalizeUnbond(500)).is_err());

        // Finalizing at epoch 6 succeeds.
        let ready = LpBondState {
            current_epoch: 6,
            ..mid
        };
        let exited = LpBondState {
            active_bond: 500,
            unbonding_amount: 0,
            unlock_epoch: 6,
            current_epoch: 6,
            is_slashed: false,
        };
        assert!(check_lp_cooldown_bond(&ready, &exited, LpBondAction::FinalizeUnbond(500)).is_ok());

        // Slashed bond cannot withdraw even after cooldown.
        let slashed = LpBondState {
            is_slashed: true,
            ..ready
        };
        assert!(check_lp_cooldown_bond(&slashed, &exited, LpBondAction::FinalizeUnbond(500)).is_err());
    }

    #[test]
    fn audit_regression_amm_fee_bypass_and_lp_deposit_overflow() {
        // 1. dx_in = 0 cannot bypass fee_bps on X->Y swaps.
        let prior = AmmPoolState {
            reserve_x: 1_000_000,
            reserve_y: 1_000_000,
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        let unpaid_xy = AmmPoolState {
            reserve_x: 1_100_000,
            reserve_y: 909_091, // satisfies x'*y' >= x*y, underpays 0.30% LP fee
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        assert!(check_amm_constant_product(&prior, &unpaid_xy, 0).is_err());

        // 2. Y->X swaps also enforce fee_bps.
        let unpaid_yx = AmmPoolState {
            reserve_x: 909_091,
            reserve_y: 1_100_000,
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        assert!(check_amm_constant_product(&prior, &unpaid_yx, 0).is_err());

        // 3. LP Deposit cannot push active_bond + unbonding_amount above u128::MAX.
        let lp_prior = LpBondState {
            active_bond: u128::MAX - 10,
            unbonding_amount: 5,
            unlock_epoch: 2,
            current_epoch: 1,
            is_slashed: false,
        };
        let lp_overflow = LpBondState {
            active_bond: u128::MAX,
            ..lp_prior
        };
        assert!(check_lp_cooldown_bond(&lp_prior, &lp_overflow, LpBondAction::Deposit(10)).is_err());

        // 4. Zero-amount Slash cannot mark a bond slashed with zero penalty.
        let lp_zero_slash = LpBondState {
            is_slashed: true,
            ..lp_prior
        };
        assert!(check_lp_cooldown_bond(&lp_prior, &lp_zero_slash, LpBondAction::Slash(0)).is_err());
    }

    #[test]
    fn large_reserve_amm_swap_and_zero_unbond_at_max_epoch() {
        let rx = 1u128 << 122;
        let ry = 1u128 << 122;
        let prior = AmmPoolState {
            reserve_x: rx,
            reserve_y: ry,
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        let dx_in = 1u128 << 118;
        let next = AmmPoolState {
            reserve_x: rx + dx_in,
            reserve_y: ry, // conservative: 0 output always pays >= required fee
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        assert!(check_amm_constant_product(&prior, &next, dx_in).is_ok());

        // Non-zero output with sufficient fee at large reserves also avoids spurious U256 overflow.
        let dy_out = 1u128 << 117;
        let next_valid = AmmPoolState {
            reserve_x: rx + dx_in,
            reserve_y: ry - dy_out,
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        assert!(check_amm_constant_product(&prior, &next_valid, dx_in).is_ok());

        let lp_max = LpBondState {
            active_bond: 1_000,
            unbonding_amount: 0,
            unlock_epoch: 0,
            current_epoch: u64::MAX,
            is_slashed: false,
        };
        assert!(check_lp_cooldown_bond(&lp_max, &lp_max, LpBondAction::RequestUnbond(0)).is_ok());
    }

    fn next_rand(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn invariant_id_digest_is_bound_to_lean_source() {
        let tok_src = include_bytes!("../../invariants/Mote/TokenConservation.lean");
        let amm_src = include_bytes!("../../invariants/Mote/AmmConstantProduct.lean");
        let lp_src = include_bytes!("../../invariants/Mote/LpCooldownBond.lean");
        assert_eq!(
            InvariantId::TokenConservation.digest(),
            domain_hash(
                b"MOTE:INV:V2",
                &[&InvariantId::TokenConservation.as_u32().to_le_bytes(), tok_src]
            )
        );
        assert_eq!(
            InvariantId::AmmConstantProduct.digest(),
            domain_hash(
                b"MOTE:INV:V2",
                &[&InvariantId::AmmConstantProduct.as_u32().to_le_bytes(), amm_src]
            )
        );
        assert_eq!(
            InvariantId::LpCooldownBond.digest(),
            domain_hash(
                b"MOTE:INV:V2",
                &[&InvariantId::LpCooldownBond.as_u32().to_le_bytes(), lp_src]
            )
        );
        // Must differ from the legacy name-only V1 hash.
        let legacy_tok = domain_hash(
            b"MOTE:INV:V1",
            &[
                &InvariantId::TokenConservation.as_u32().to_le_bytes(),
                b"Mote.TokenConservation.v1",
            ],
        );
        assert_ne!(InvariantId::TokenConservation.digest(), legacy_tok);
    }

    #[test]
    fn differential_token_conservation_matches_lean_spec() {
        let mut rng = 0x5EED_CAFE_1234_5678u64;
        for _ in 0..500 {
            let a = u128::from(next_rand(&mut rng) % 100_000);
            let b = u128::from(next_rand(&mut rng) % 100_000);
            let supply = a + b;
            let prior = TokenState {
                balance_a: a,
                balance_b: b,
                total_supply: supply,
            };
            let amount = u128::from(next_rand(&mut rng) % 120_000);
            let fee_burned = u128::from(next_rand(&mut rng) % 2_000);
            // Construct candidate next state (valid when amount + fee_burned <= a).
            let next_a = a.saturating_sub(amount).saturating_sub(fee_burned);
            let next_b = b + amount;
            let next_supply = supply.saturating_sub(fee_burned);
            let next = TokenState {
                balance_a: next_a,
                balance_b: next_b,
                total_supply: next_supply,
            };
            // Reference Lean `validTokenTransferWithBurn` predicate:
            let lean_ok = prior.balance_a + prior.balance_b == prior.total_supply
                && amount + fee_burned <= prior.balance_a
                && next.balance_a == prior.balance_a - amount - fee_burned
                && next.balance_b == prior.balance_b + amount
                && next.total_supply == prior.total_supply - fee_burned;
            assert_eq!(
                check_token_conservation(&prior, &next, fee_burned).is_ok(),
                lean_ok,
                "token mismatch: prior={prior:?} next={next:?} amount={amount} fee={fee_burned}"
            );
        }
    }

    #[test]
    fn differential_amm_constant_product_matches_lean_spec() {
        let mut rng = 0xA110_C0DE_DEAD_BEEFu64;
        for i in 0..500 {
            let rx = u128::from(next_rand(&mut rng) % 50_000);
            let ry = u128::from(next_rand(&mut rng) % 50_000);
            let fee_bps = (next_rand(&mut rng) % 10_200) as u16;
            let lp_shares = u128::from(next_rand(&mut rng) % 10_000);
            let prior = AmmPoolState {
                reserve_x: rx,
                reserve_y: ry,
                fee_bps,
                lp_shares,
            };
            let delta = u128::from(next_rand(&mut rng) % 5_000 + 1);
            let swap_xy = i % 2 == 0;
            let (next_x, next_y, declared_dx) = if swap_xy {
                let ny = u128::from(next_rand(&mut rng) % (ry.max(1) + 5) as u64);
                (rx + delta, ny, if i % 4 == 0 { delta } else { 0 })
            } else {
                let nx = u128::from(next_rand(&mut rng) % (rx.max(1) + 5) as u64);
                (nx, ry + delta, 0)
            };
            let next = AmmPoolState {
                reserve_x: next_x,
                reserve_y: next_y,
                fee_bps,
                lp_shares,
            };
            // Reference Lean `validFeeSwapXToY` / `validFeeSwapYToX` / `validAmmSwap` (no overflow at u64 scale):
            let wf = rx > 0 && ry > 0 && next_x > 0 && next_y > 0 && u128::from(fee_bps) < BPS_DENOM;
            let lean_k_ok = rx * ry <= next_x * next_y;
            let lean_fee_ok = if !wf || (declared_dx > 0 && next_y > ry) {
                false
            } else if swap_xy && next_y <= ry {
                rx * ry * BPS_DENOM
                    <= (rx * BPS_DENOM + delta * (BPS_DENOM - u128::from(fee_bps))) * next_y
            } else if !swap_xy && next_x <= rx {
                ry * rx * BPS_DENOM
                    <= (ry * BPS_DENOM + delta * (BPS_DENOM - u128::from(fee_bps))) * next_x
            } else {
                true
            };
            let expected = wf && lean_k_ok && lean_fee_ok;
            assert_eq!(
                check_amm_constant_product(&prior, &next, declared_dx).is_ok(),
                expected,
                "amm mismatch: i={i} prior={prior:?} next={next:?} dx={declared_dx}"
            );
        }
    }

    #[test]
    fn differential_lp_cooldown_bond_matches_lean_spec() {
        let mut rng = 0xB0AD_CAFE_F00D_1234u64;
        for i in 0..400 {
            let active = u128::from(next_rand(&mut rng) % 10_000);
            let unbonding = u128::from(next_rand(&mut rng) % 10_000);
            let unlock = next_rand(&mut rng) % 10;
            let cur = next_rand(&mut rng) % 10;
            let next_cur = cur.saturating_add(next_rand(&mut rng) % 3);
            let is_slashed = (next_rand(&mut rng) & 7) == 0;
            let prior = LpBondState {
                active_bond: active,
                unbonding_amount: unbonding,
                unlock_epoch: unlock,
                current_epoch: cur,
                is_slashed,
            };
            let amt = u128::from(next_rand(&mut rng) % 12_000);
            let action = match i % 4 {
                0 => LpBondAction::Deposit(amt),
                1 => LpBondAction::RequestUnbond(amt),
                2 => LpBondAction::FinalizeUnbond(amt),
                _ => LpBondAction::Slash(amt),
            };
            let next = match action {
                LpBondAction::Deposit(a) => LpBondState {
                    active_bond: active + a,
                    current_epoch: next_cur,
                    ..prior
                },
                LpBondAction::RequestUnbond(a) => {
                    let req_unlock = if a == 0 {
                        unlock
                    } else {
                        unlock.max(cur + COOLDOWN_EPOCHS)
                    };
                    LpBondState {
                        active_bond: active.saturating_sub(a),
                        unbonding_amount: unbonding + a,
                        unlock_epoch: req_unlock,
                        current_epoch: next_cur,
                        is_slashed,
                    }
                }
                LpBondAction::FinalizeUnbond(a) => LpBondState {
                    unbonding_amount: unbonding.saturating_sub(a),
                    current_epoch: next_cur,
                    ..prior
                },
                LpBondAction::Slash(a) => {
                    let from_active = a.min(active);
                    let from_unb = a.saturating_sub(from_active).min(unbonding);
                    LpBondState {
                        active_bond: active - from_active,
                        unbonding_amount: unbonding - from_unb,
                        unlock_epoch: unlock,
                        current_epoch: next_cur,
                        is_slashed: true,
                    }
                }
            };
            let expected = match action {
                LpBondAction::Deposit(_) => next_cur >= cur,
                LpBondAction::RequestUnbond(a) => a <= active && next_cur >= cur,
                LpBondAction::FinalizeUnbond(a) => {
                    !is_slashed && cur >= unlock && a <= unbonding && next_cur >= cur
                }
                LpBondAction::Slash(a) => {
                    a > 0 && a <= active + unbonding && next_cur >= cur
                }
            };
            assert_eq!(
                check_lp_cooldown_bond(&prior, &next, action).is_ok(),
                expected,
                "lp mismatch: prior={prior:?} next={next:?} action={action:?}"
            );
        }
    }
}
