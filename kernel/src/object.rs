//! Versioned objects, multi-object transitions, and the 5 kernel validity checks (§2).
//!
//! A transition is valid iff the kernel confirms all five rules:
//! 1. **Conservation:** per asset, `inputs + minted == outputs + fee + burned`.
//!    Only the asset's own invariant may mint or burn it.
//! 2. **Authorization:** every owned input has a valid SLH-DSA signature bound to
//!    `chain_id_hash`, the exact inputs and outputs, and an `expiry_height`.
//! 3. **No replay:** each `(object_id, version)` input is consumed at most once,
//!    and creating a `version == 0` output whose `(id, 0)` was already spent is forbidden.
//! 4. **Invariants:** every touched object satisfies its immutable rule before and after,
//!    and pool `total_lp`/reserve deltas match actual LP and asset flows bound inside [`PoolState`].
//! 5. **Resource limits:** object count, payload size, and fee bounds are enforced.

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{domain_hash, Digest};
pub use crate::invariant::AssetId;
use crate::invariant::{
    check_pool_create, check_pool_invariant, checked_delta, BondState, InvariantError,
    InvariantKind, PoolState, TokenPayload, VestingState, MIN_LOCKED_LP,
};
use crate::slh_dsa::{verify_slh, SlhPublicKey, SlhSignature};

/// Object ownership rule (§2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ownership {
    /// Changes only with the owner's SLH-DSA signature.
    Owned(Digest),
    /// Shared object (e.g., pool): changeable by anyone satisfying its invariant.
    Shared,
}

/// Versioned state object naming the immutable invariant digest governing it (§2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VersionedObject {
    /// Stable object identifier.
    pub id: Digest,
    /// Monotonic object version (consumed at most once).
    pub version: u64,
    /// Immutable invariant digest governing this object.
    pub invariant_id: Digest,
    /// Ownership mode (`Owned(pk_hash)` or `Shared`).
    pub ownership: Ownership,
    /// Optional asset ID carried by this object (e.g. token coin balance).
    pub asset: Option<AssetId>,
    /// Opaque serialized invariant state payload.
    pub payload: Vec<u8>,
}

impl VersionedObject {
    /// Returns the `(object_id, version)` spend key checked for replay protection.
    pub fn version_key(&self) -> (Digest, u64) {
        (self.id, self.version)
    }

    /// Returns the canonical 32-byte commitment over every field of this object.
    pub fn commitment(&self) -> Digest {
        let (own_tag, own_bytes): ([u8; 1], [u8; 32]) = match self.ownership {
            Ownership::Owned(pk) => ([0], pk.0),
            Ownership::Shared => ([1], [0u8; 32]),
        };
        let (asset_tag, asset_bytes): ([u8; 1], [u8; 32]) = match self.asset {
            Some(a) => ([1], a.0 .0),
            None => ([0], [0u8; 32]),
        };
        let ver = self.version.to_le_bytes();
        let plen = (self.payload.len() as u64).to_le_bytes();
        domain_hash(
            b"MOTE:V3:OBJ",
            &[
                self.id.as_bytes(),
                &ver,
                self.invariant_id.as_bytes(),
                &own_tag,
                &own_bytes,
                &asset_tag,
                &asset_bytes,
                &plen,
                &self.payload,
            ],
        )
    }
}

/// Two-part fee declared in every transition (§9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeclaredFee {
    /// Base fee in MOTE (burned; grants zero voting power).
    pub base_fee: u128,
    /// Service fee in MOTE (split among bonders, folders, and storage nodes).
    pub service_fee: u128,
}

impl DeclaredFee {
    /// Total fee debited from inputs (`base_fee + service_fee`).
    pub fn total(&self) -> Option<u128> {
        self.base_fee.checked_add(self.service_fee)
    }
}

/// Resource limits enforced on every transition (§2.5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResourceLimits {
    /// Maximum input + output objects touched in one transition.
    pub max_touched_objects: usize,
    /// Maximum payload bytes per object.
    pub max_object_payload_bytes: usize,
    /// Maximum serialized proof envelope size in bytes.
    pub max_proof_bytes: usize,
    /// Minimum required base fee per touched object.
    pub min_base_fee_per_object: u128,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_touched_objects: 16,
            max_object_payload_bytes: 1024,
            max_proof_bytes: 64 * 1024,
            min_base_fee_per_object: 100,
        }
    }
}

/// Authorization signature bundle for an owned input (kept as private witness inside proof).
#[derive(Clone, Debug)]
pub struct InputAuth {
    /// Owner's SLH-DSA public key (its `key_hash()` must match `Ownership::Owned(pk_hash)`).
    pub public_key: SlhPublicKey,
    /// Stateless SLH-DSA signature over [`Transition::signing_message`].
    pub signature: SlhSignature,
}

/// Multi-object atomic state transition (§2).
///
/// Pool asset IDs are stored immutably inside [`PoolState`] rather than supplied by the
/// transaction. Raw `authorizations` are kept separate from `tx_id()`.
#[derive(Clone, Debug)]
pub struct Transition {
    /// Domain-separated hash of the target `chain_id`.
    pub chain_id_hash: Digest,
    /// Exact input objects consumed by this transition.
    pub inputs: Vec<VersionedObject>,
    /// Exact output objects created by this transition.
    pub outputs: Vec<VersionedObject>,
    /// Two-part fee declared in MOTE (`base_fee` burned + `service_fee`).
    pub fee: DeclaredFee,
    /// Transaction expiry block height (inclusive).
    pub expiry_height: u64,
    /// Per-owner authorization signatures keyed by `pk_hash`.
    pub authorizations: BTreeMap<Digest, InputAuth>,
}

impl Transition {
    /// Computes the canonical signing digest binding `chain_id`, exact inputs, exact outputs,
    /// fees, and expiry (§2.2).
    pub fn signing_message(&self) -> Digest {
        let mut parts_owned: Vec<[u8; 32]> =
            Vec::with_capacity(self.inputs.len() + self.outputs.len());
        for obj in &self.inputs {
            parts_owned.push(obj.commitment().0);
        }
        for obj in &self.outputs {
            parts_owned.push(obj.commitment().0);
        }
        let in_count = (self.inputs.len() as u32).to_le_bytes();
        let out_count = (self.outputs.len() as u32).to_le_bytes();
        let base = self.fee.base_fee.to_le_bytes();
        let svc = self.fee.service_fee.to_le_bytes();
        let exp = self.expiry_height.to_le_bytes();
        let mut refs: Vec<&[u8]> = Vec::with_capacity(parts_owned.len() + 6);
        refs.push(self.chain_id_hash.as_bytes());
        refs.push(&in_count);
        refs.push(&out_count);
        refs.push(&base);
        refs.push(&svc);
        refs.push(&exp);
        for p in &parts_owned {
            refs.push(p);
        }
        domain_hash(b"MOTE:V3:TX_SIGN", &refs)
    }

    /// Public body digest (commits to all state deltas without raw signatures).
    pub fn tx_id(&self) -> Digest {
        domain_hash(b"MOTE:V3:TX_ID", &[self.signing_message().as_bytes()])
    }
}

/// Errors returned by the 5 kernel validity checks (§2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    /// Wrong chain ID binding.
    ChainIdMismatch,
    /// Transaction expired (`expiry_height < current_height`).
    Expired,
    /// Transition had no inputs and no outputs.
    EmptyTransition,
    /// Resource limit exceeded (§2.5).
    ResourceLimit(&'static str),
    /// Fee below minimum required for touched objects (§2.5).
    InsufficientFee,
    /// Duplicate input `(object_id, version)`, already spent, or recreating spent `(id, 0)` (§2.3).
    ReplayDetected(Digest, u64),
    /// Required owner authorization missing or invalid (§2.2).
    Unauthorized(Digest),
    /// Attempted to change a `Shared` object into `Owned(_)` (hijacking).
    SharedOwnershipChange(Digest),
    /// Attempted to delete/burn a `Pool` object without producing a matching output.
    PoolDeleted(Digest),
    /// Unknown invariant digest (§2.4).
    UnknownInvariant(Digest),
    /// Attempted to mutate an object's immutable invariant ID (§2).
    InvariantUpgradeAttempt,
    /// Output object version did not increment strictly from input version.
    InvalidVersion,
    /// Conservation violated for an asset (§2.1).
    ConservationViolated(AssetId),
    /// Invariant predicate rejected the state transition (§2.4).
    InvariantFailed(InvariantError),
}

impl core::fmt::Display for KernelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ChainIdMismatch => write!(f, "transition chain_id mismatch"),
            Self::Expired => write!(f, "transition expired"),
            Self::EmptyTransition => write!(f, "empty transition"),
            Self::ResourceLimit(s) => write!(f, "resource limit exceeded: {s}"),
            Self::InsufficientFee => write!(f, "base fee below minimum for touched objects"),
            Self::ReplayDetected(id, v) => write!(f, "replay detected for {id}@{v}"),
            Self::Unauthorized(pk) => write!(f, "missing or invalid signature for {pk}"),
            Self::SharedOwnershipChange(id) => write!(f, "shared object {id} cannot change ownership"),
            Self::PoolDeleted(id) => write!(f, "pool object {id} cannot be deleted"),
            Self::UnknownInvariant(d) => write!(f, "unknown invariant digest {d}"),
            Self::InvariantUpgradeAttempt => write!(f, "invariants cannot be upgraded"),
            Self::InvalidVersion => write!(f, "output version must equal input version + 1"),
            Self::ConservationViolated(a) => write!(f, "conservation violated for asset {}", a.0),
            Self::InvariantFailed(e) => write!(f, "invariant failed: {e}"),
        }
    }
}

impl std::error::Error for KernelError {}

/// Context supplied by the validator/node when verifying a [`Transition`].
pub struct VerifyContext<'a> {
    /// Expected chain ID digest.
    pub chain_id_hash: &'a Digest,
    /// Current block height (checked against `expiry_height`).
    pub current_height: u64,
    /// Current epoch day index (for vesting and bond unbonding transitions).
    pub current_day: u64,
    /// Already-spent `(object_id, version)` set.
    pub spent_versions: &'a BTreeSet<(Digest, u64)>,
    /// Resource limits enforced for this block.
    pub limits: &'a ResourceLimits,
    /// Proof envelope byte size (if accompanied by a proof).
    pub proof_bytes: usize,
}

fn checked_map_add(
    map: &mut BTreeMap<AssetId, i128>,
    asset: AssetId,
    delta: i128,
) -> Result<(), KernelError> {
    let next = map
        .get(&asset)
        .copied()
        .unwrap_or(0)
        .checked_add(delta)
        .ok_or(KernelError::InvariantFailed(InvariantError::Overflow))?;
    map.insert(asset, next);
    Ok(())
}

/// Executes all **5 v0.3 kernel validity checks (§2)** against `tx`.
pub fn verify_transition(tx: &Transition, ctx: &VerifyContext<'_>) -> Result<(), KernelError> {
    // Chain ID & expiry checks (§2.2).
    if &tx.chain_id_hash != ctx.chain_id_hash {
        return Err(KernelError::ChainIdMismatch);
    }
    if tx.expiry_height < ctx.current_height {
        return Err(KernelError::Expired);
    }
    if tx.inputs.is_empty() && tx.outputs.is_empty() {
        return Err(KernelError::EmptyTransition);
    }

    // 5. Resource limits (§2.5).
    let touched = tx
        .inputs
        .len()
        .checked_add(tx.outputs.len())
        .ok_or(KernelError::ResourceLimit("touched count overflow"))?;
    if touched > ctx.limits.max_touched_objects {
        return Err(KernelError::ResourceLimit("too many touched objects"));
    }
    if ctx.proof_bytes > ctx.limits.max_proof_bytes {
        return Err(KernelError::ResourceLimit("proof exceeds max size"));
    }
    let min_base = ctx
        .limits
        .min_base_fee_per_object
        .checked_mul(touched as u128)
        .ok_or(KernelError::ResourceLimit("fee calculation overflow"))?;
    if tx.fee.base_fee < min_base {
        return Err(KernelError::InsufficientFee);
    }
    for obj in tx.inputs.iter().chain(tx.outputs.iter()) {
        if obj.payload.len() > ctx.limits.max_object_payload_bytes {
            return Err(KernelError::ResourceLimit("object payload too large"));
        }
    }

    // 3. No replay (§2.3) + 2. Authorization (§2.2) + index inputs.
    let sign_msg = tx.signing_message();
    let mut seen_in: BTreeSet<(Digest, u64)> = BTreeSet::new();
    let mut inputs_by_id: BTreeMap<Digest, &VersionedObject> = BTreeMap::new();
    let mut verified_signers: BTreeSet<Digest> = BTreeSet::new();
    let mut in_assets: BTreeMap<AssetId, u128> = BTreeMap::new();
    let mut out_assets: BTreeMap<AssetId, u128> = BTreeMap::new();
    let mut pool_input_ids: Vec<Digest> = Vec::new();
    let mut vesting_delta_out: i128 = 0; // positive = MOTE released from vesting, negative = locked into new vault
    let mut bond_delta_out: i128 = 0;    // positive = MOTE released from bond, negative = locked into bond

    for inp in &tx.inputs {
        let vk = inp.version_key();
        if !seen_in.insert(vk) || ctx.spent_versions.contains(&vk) {
            return Err(KernelError::ReplayDetected(inp.id, inp.version));
        }
        if inputs_by_id.insert(inp.id, inp).is_some() {
            return Err(KernelError::ReplayDetected(inp.id, inp.version));
        }
        if let Ownership::Owned(owner) = inp.ownership {
            if !verified_signers.contains(&owner) {
                let auth = tx
                    .authorizations
                    .get(&owner)
                    .ok_or(KernelError::Unauthorized(owner))?;
                if auth.public_key.key_hash() != owner {
                    return Err(KernelError::Unauthorized(owner));
                }
                verify_slh(&auth.public_key, sign_msg.as_bytes(), &auth.signature)
                    .map_err(|_| KernelError::Unauthorized(owner))?;
                verified_signers.insert(owner);
            }
        }
        let kind = InvariantKind::from_digest(&inp.invariant_id)
            .ok_or(KernelError::UnknownInvariant(inp.invariant_id))?;
        match kind {
            InvariantKind::Token => {
                let asset = inp.asset.ok_or(KernelError::InvariantFailed(
                    InvariantError::MalformedPayload("token missing asset"),
                ))?;
                let tok = TokenPayload::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
                let entry = in_assets.entry(asset).or_insert(0);
                *entry = entry
                    .checked_add(tok.amount)
                    .ok_or(KernelError::ConservationViolated(asset))?;
            }
            InvariantKind::Pool => {
                let ps = PoolState::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
                ps.check_valid().map_err(KernelError::InvariantFailed)?;
                pool_input_ids.push(inp.id);
            }
            InvariantKind::Vesting => {
                let _ = VestingState::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
            }
            InvariantKind::Bond => {
                let bs = BondState::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
                bs.check_valid().map_err(KernelError::InvariantFailed)?;
            }
        }
    }

    // Track outputs, check immutable invariant IDs, versions, ownership rules, and accumulate assets.
    let mut outputs_by_id: BTreeMap<Digest, &VersionedObject> = BTreeMap::new();
    let mut lp_delta_allowed: BTreeMap<AssetId, i128> = BTreeMap::new();
    let mut pool_reserve_delta_x: BTreeMap<AssetId, i128> = BTreeMap::new();
    let mut pool_reserve_delta_y: BTreeMap<AssetId, i128> = BTreeMap::new();

    for out in &tx.outputs {
        if outputs_by_id.insert(out.id, out).is_some() {
            return Err(KernelError::InvalidVersion);
        }
        let kind = InvariantKind::from_digest(&out.invariant_id)
            .ok_or(KernelError::UnknownInvariant(out.invariant_id))?;
        if let Some(prev) = inputs_by_id.get(&out.id) {
            if prev.invariant_id != out.invariant_id {
                return Err(KernelError::InvariantUpgradeAttempt);
            }
            if prev.ownership == Ownership::Shared && out.ownership != Ownership::Shared {
                return Err(KernelError::SharedOwnershipChange(out.id));
            }
            let expected_ver = prev
                .version
                .checked_add(1)
                .ok_or(KernelError::InvalidVersion)?;
            if out.version != expected_ver {
                return Err(KernelError::InvalidVersion);
            }
        } else {
            if out.version != 0 {
                return Err(KernelError::InvalidVersion);
            }
            if ctx.spent_versions.contains(&(out.id, 0)) {
                return Err(KernelError::ReplayDetected(out.id, 0));
            }
        }

        match kind {
            InvariantKind::Token => {
                let asset = out.asset.ok_or(KernelError::InvariantFailed(
                    InvariantError::MalformedPayload("token missing asset"),
                ))?;
                let tok = TokenPayload::decode(&out.payload).map_err(KernelError::InvariantFailed)?;
                let entry = out_assets.entry(asset).or_insert(0);
                *entry = entry
                    .checked_add(tok.amount)
                    .ok_or(KernelError::ConservationViolated(asset))?;
            }
            InvariantKind::Pool => {
                let next_ps = PoolState::decode(&out.payload).map_err(KernelError::InvariantFailed)?;
                let lp_asset = AssetId::lp_for_pool(&out.id);
                if let Some(prev) = inputs_by_id.get(&out.id) {
                    let prev_ps =
                        PoolState::decode(&prev.payload).map_err(KernelError::InvariantFailed)?;
                    // 4. Exact §3 PoolInvariant predicate (also enforces immutable asset_x, asset_y).
                    check_pool_invariant(&prev_ps, &next_ps).map_err(KernelError::InvariantFailed)?;
                    let d_lp = checked_delta(prev_ps.total_lp, next_ps.total_lp)
                        .map_err(KernelError::InvariantFailed)?;
                    let d_x = checked_delta(prev_ps.reserve_x, next_ps.reserve_x)
                        .map_err(KernelError::InvariantFailed)?;
                    let d_y = checked_delta(prev_ps.reserve_y, next_ps.reserve_y)
                        .map_err(KernelError::InvariantFailed)?;
                    if d_lp != 0 {
                        checked_map_add(&mut lp_delta_allowed, lp_asset, d_lp)?;
                    }
                    checked_map_add(&mut pool_reserve_delta_x, next_ps.asset_x, d_x)?;
                    checked_map_add(&mut pool_reserve_delta_y, next_ps.asset_y, d_y)?;
                } else {
                    // Pool creation permanently locks MIN_LOCKED_LP out of circulation.
                    check_pool_create(&next_ps, MIN_LOCKED_LP)
                        .map_err(KernelError::InvariantFailed)?;
                    let circulable_lp = next_ps
                        .total_lp
                        .checked_sub(MIN_LOCKED_LP)
                        .ok_or(KernelError::InvariantFailed(InvariantError::InsufficientLockedLp))?;
                    let d_lp = i128::try_from(circulable_lp)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    let d_x = i128::try_from(next_ps.reserve_x)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    let d_y = i128::try_from(next_ps.reserve_y)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    checked_map_add(&mut lp_delta_allowed, lp_asset, d_lp)?;
                    checked_map_add(&mut pool_reserve_delta_x, next_ps.asset_x, d_x)?;
                    checked_map_add(&mut pool_reserve_delta_y, next_ps.asset_y, d_y)?;
                }
            }
            InvariantKind::Vesting => {
                let next_v =
                    VestingState::decode(&out.payload).map_err(KernelError::InvariantFailed)?;
                if let Some(prev) = inputs_by_id.get(&out.id) {
                    let prev_v =
                        VestingState::decode(&prev.payload).map_err(KernelError::InvariantFailed)?;
                    VestingState::check_transition(&prev_v, &next_v, ctx.current_day)
                        .map_err(KernelError::InvariantFailed)?;
                    let released = next_v.claimed.saturating_sub(prev_v.claimed);
                    let released_i = i128::try_from(released)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    vesting_delta_out = vesting_delta_out
                        .checked_add(released_i)
                        .ok_or(KernelError::InvariantFailed(InvariantError::Overflow))?;
                } else {
                    next_v.check_create().map_err(KernelError::InvariantFailed)?;
                    let grant_i = i128::try_from(next_v.total_grant)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    vesting_delta_out = vesting_delta_out
                        .checked_sub(grant_i)
                        .ok_or(KernelError::InvariantFailed(InvariantError::Overflow))?;
                }
            }
            InvariantKind::Bond => {
                let next_b = BondState::decode(&out.payload).map_err(KernelError::InvariantFailed)?;
                if let Some(prev) = inputs_by_id.get(&out.id) {
                    let prev_b =
                        BondState::decode(&prev.payload).map_err(KernelError::InvariantFailed)?;
                    BondState::check_transition(&prev_b, &next_b, ctx.current_day)
                        .map_err(KernelError::InvariantFailed)?;
                    let prev_mote = prev_b.total_locked_mote().map_err(KernelError::InvariantFailed)?;
                    let next_mote = next_b.total_locked_mote().map_err(KernelError::InvariantFailed)?;
                    // Released MOTE = prev_mote - next_mote (positive adds to available inputs).
                    let rel = checked_delta(next_mote, prev_mote)
                        .map_err(KernelError::InvariantFailed)?;
                    bond_delta_out = bond_delta_out
                        .checked_add(rel)
                        .ok_or(KernelError::InvariantFailed(InvariantError::Overflow))?;
                } else {
                    next_b.check_create().map_err(KernelError::InvariantFailed)?;
                    let locked = next_b.total_locked_mote().map_err(KernelError::InvariantFailed)?;
                    let locked_i = i128::try_from(locked)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    bond_delta_out = bond_delta_out
                        .checked_sub(locked_i)
                        .ok_or(KernelError::InvariantFailed(InvariantError::Overflow))?;
                }
            }
        }
    }

    // Forbid deleting/burning any Pool input object.
    for pool_id in pool_input_ids {
        if !outputs_by_id.contains_key(&pool_id) {
            return Err(KernelError::PoolDeleted(pool_id));
        }
    }

    // Forbid deleting/burning Vesting or Bond inputs silently without conserving value.
    for inp in &tx.inputs {
        if !outputs_by_id.contains_key(&inp.id) {
            let kind = InvariantKind::from_digest(&inp.invariant_id);
            if matches!(kind, Some(InvariantKind::Vesting)) {
                return Err(KernelError::InvariantFailed(InvariantError::VestingLocked));
            }
            if matches!(kind, Some(InvariantKind::Bond)) {
                return Err(KernelError::InvariantFailed(InvariantError::BondRuleViolated(
                    "bond object cannot be deleted",
                )));
            }
        }
    }

    // 1. Conservation (§2.1): for every asset,
    //    `inputs + lp_mint_d + mote_released == outputs + fee + pool_reserve_d`.
    let mut all_assets: BTreeSet<AssetId> = BTreeSet::new();
    all_assets.extend(in_assets.keys().copied());
    all_assets.extend(out_assets.keys().copied());
    all_assets.extend(lp_delta_allowed.keys().copied());
    all_assets.extend(pool_reserve_delta_x.keys().copied());
    all_assets.extend(pool_reserve_delta_y.keys().copied());
    all_assets.insert(AssetId::mote());

    let total_fee = tx
        .fee
        .total()
        .ok_or_else(|| KernelError::ConservationViolated(AssetId::mote()))?;

    for asset in all_assets {
        let in_sum = in_assets.get(&asset).copied().unwrap_or(0);
        let out_sum = out_assets.get(&asset).copied().unwrap_or(0);
        let fee_out = if asset == AssetId::mote() { total_fee } else { 0 };
        let extra_mote = if asset == AssetId::mote() {
            vesting_delta_out
                .checked_add(bond_delta_out)
                .ok_or(KernelError::ConservationViolated(asset))?
        } else {
            0
        };
        let pool_reserve_d = pool_reserve_delta_x
            .get(&asset)
            .copied()
            .unwrap_or(0)
            .checked_add(pool_reserve_delta_y.get(&asset).copied().unwrap_or(0))
            .ok_or(KernelError::ConservationViolated(asset))?;
        let lp_mint_d = lp_delta_allowed.get(&asset).copied().unwrap_or(0);

        let lhs = i128::try_from(in_sum)
            .ok()
            .and_then(|v| v.checked_add(lp_mint_d))
            .and_then(|v| v.checked_add(extra_mote))
            .ok_or(KernelError::ConservationViolated(asset))?;
        let rhs = i128::try_from(out_sum)
            .ok()
            .and_then(|v| i128::try_from(fee_out).ok().and_then(|f| v.checked_add(f)))
            .and_then(|v| v.checked_add(pool_reserve_d))
            .ok_or(KernelError::ConservationViolated(asset))?;
        if lhs != rhs {
            return Err(KernelError::ConservationViolated(asset));
        }
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::hash::chain_id_hash;
    use crate::slh_dsa::SlhKeypair;

    fn coin(id_seed: &[u8], owner: Digest, asset: AssetId, amount: u128, version: u64) -> VersionedObject {
        VersionedObject {
            id: domain_hash(b"TEST:COIN", &[id_seed]),
            version,
            invariant_id: InvariantKind::Token.digest(),
            ownership: Ownership::Owned(owner),
            asset: Some(asset),
            payload: TokenPayload { amount }.encode(),
        }
    }

    fn sign_tx(tx: &mut Transition, signers: &[&SlhKeypair]) {
        let msg = tx.signing_message();
        for kp in signers {
            let pk = kp.public_key();
            tx.authorizations.insert(
                pk.key_hash(),
                InputAuth {
                    public_key: pk,
                    signature: kp.sign(msg.as_bytes()),
                },
            );
        }
    }

    #[test]
    fn multi_object_atomic_pool_swap_and_security_regressions() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let trader = SlhKeypair::from_seed([7u8; 32]);
        let trader_pk = trader.key_hash();
        let pool_id = domain_hash(b"TEST:POOL", &[b"MOTE-USDC"]);

        let pool_prev = PoolState {
            asset_x: AssetId::mote(),
            asset_y: AssetId::usdc(),
            reserve_x: 1_000_000,
            reserve_y: 2_000_000,
            total_lp: 1_000_000,
        };
        let in_x: u128 = 10_000;
        let out_y: u128 = 19_743;
        let pool_next = PoolState {
            reserve_x: pool_prev.reserve_x + in_x,
            reserve_y: pool_prev.reserve_y - out_y,
            ..pool_prev
        };
        let pool_in = VersionedObject {
            id: pool_id,
            version: 0,
            invariant_id: InvariantKind::Pool.digest(),
            ownership: Ownership::Shared,
            asset: None,
            payload: pool_prev.encode(),
        };
        let pool_out = VersionedObject {
            version: 1,
            payload: pool_next.encode(),
            ..pool_in.clone()
        };

        let fee = DeclaredFee {
            base_fee: 600,
            service_fee: 400,
        };
        let mote_in = coin(b"mote-in", trader_pk, AssetId::mote(), in_x + 1_000, 0);
        let usdc_out = coin(b"usdc-out", trader_pk, AssetId::usdc(), out_y, 0);

        let mut tx = Transition {
            chain_id_hash: cid,
            inputs: vec![pool_in, mote_in],
            outputs: vec![pool_out, usdc_out],
            fee,
            expiry_height: 10,
            authorizations: BTreeMap::new(),
        };
        sign_tx(&mut tx, &[&trader]);

        let spent = BTreeSet::new();
        let limits = ResourceLimits::default();
        let ctx = VerifyContext {
            chain_id_hash: &cid,
            current_height: 1,
            current_day: 0,
            spent_versions: &spent,
            limits: &limits,
            proof_bytes: 1024,
        };
        verify_transition(&tx, &ctx).unwrap();

        // Hijacking Shared pool -> Owned rejected.
        let mut hijack = tx.clone();
        hijack.outputs[0].ownership = Ownership::Owned(trader_pk);
        hijack.authorizations.clear();
        sign_tx(&mut hijack, &[&trader]);
        assert_eq!(verify_transition(&hijack, &ctx), Err(KernelError::SharedOwnershipChange(pool_id)));

        // Deleting pool input rejected.
        let mut del_pool = tx.clone();
        del_pool.outputs.remove(0);
        del_pool.authorizations.clear();
        sign_tx(&mut del_pool, &[&trader]);
        assert_eq!(verify_transition(&del_pool, &ctx), Err(KernelError::PoolDeleted(pool_id)));

        // Recreating a spent version == 0 output rejected.
        let mut spent_out = BTreeSet::new();
        spent_out.insert(tx.outputs[1].version_key());
        let ctx_spent_out = VerifyContext {
            spent_versions: &spent_out,
            ..ctx
        };
        assert!(matches!(
            verify_transition(&tx, &ctx_spent_out),
            Err(KernelError::ReplayDetected(_, 0))
        ));
    }

    #[test]
    fn pool_creation_permanently_locks_min_lp() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let creator = SlhKeypair::from_seed([8u8; 32]);
        let creator_pk = creator.key_hash();
        let pool_id = domain_hash(b"TEST:POOL", &[b"NEW"]);
        let ps = PoolState {
            asset_x: AssetId::mote(),
            asset_y: AssetId::usdc(),
            reserve_x: 100_000,
            reserve_y: 100_000,
            total_lp: 100_000,
        };
        let pool_out = VersionedObject {
            id: pool_id,
            version: 0,
            invariant_id: InvariantKind::Pool.digest(),
            ownership: Ownership::Shared,
            asset: None,
            payload: ps.encode(),
        };
        let mote_in = coin(b"m", creator_pk, AssetId::mote(), 101_000, 0);
        let usdc_in = coin(b"u", creator_pk, AssetId::usdc(), 100_000, 0);
        let lp_ok = coin(b"lp", creator_pk, AssetId::lp_for_pool(&pool_id), 100_000 - MIN_LOCKED_LP, 0);

        let mut tx = Transition {
            chain_id_hash: cid,
            inputs: vec![mote_in, usdc_in],
            outputs: vec![pool_out, lp_ok],
            fee: DeclaredFee { base_fee: 600, service_fee: 400 },
            expiry_height: 10,
            authorizations: BTreeMap::new(),
        };
        sign_tx(&mut tx, &[&creator]);

        let spent = BTreeSet::new();
        let limits = ResourceLimits::default();
        let ctx = VerifyContext {
            chain_id_hash: &cid,
            current_height: 1,
            current_day: 0,
            spent_versions: &spent,
            limits: &limits,
            proof_bytes: 128,
        };
        verify_transition(&tx, &ctx).unwrap();

        // Trying to claim full total_lp without locking MIN_LOCKED_LP must fail conservation.
        let mut greedy = tx.clone();
        greedy.outputs[1].payload = TokenPayload { amount: 100_000 }.encode();
        greedy.authorizations.clear();
        sign_tx(&mut greedy, &[&creator]);
        assert_eq!(
            verify_transition(&greedy, &ctx),
            Err(KernelError::ConservationViolated(AssetId::lp_for_pool(&pool_id)))
        );
    }

    #[test]
    fn vesting_and_bond_transitions_are_enforced_by_kernel() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let alice = SlhKeypair::from_seed([11u8; 32]);
        let alice_pk = alice.key_hash();
        let spent = BTreeSet::new();
        let limits = ResourceLimits::default();

        // Vesting claim at midpoint releases exact 500_000 MOTE.
        let v_prev = VestingState { total_grant: 1_000_000, claimed: 0, start_day: 0 };
        let v_next = VestingState { claimed: 500_000, ..v_prev };
        let v_in = VersionedObject {
            id: domain_hash(b"VEST", &[b"1"]),
            version: 0,
            invariant_id: InvariantKind::Vesting.digest(),
            ownership: Ownership::Owned(alice_pk),
            asset: None,
            payload: v_prev.encode(),
        };
        let v_out = VersionedObject { version: 1, payload: v_next.encode(), ..v_in.clone() };
        let out_coin = coin(b"claimed", alice_pk, AssetId::mote(), 499_000, 0);
        let mut vtx = Transition {
            chain_id_hash: cid,
            inputs: vec![v_in],
            outputs: vec![v_out, out_coin],
            fee: DeclaredFee { base_fee: 600, service_fee: 400 },
            expiry_height: 10,
            authorizations: BTreeMap::new(),
        };
        sign_tx(&mut vtx, &[&alice]);
        let mid_day = VestingState::CLIFF_DAYS + VestingState::LINEAR_DAYS / 2;
        let ctx_mid = VerifyContext {
            chain_id_hash: &cid,
            current_height: 1,
            current_day: mid_day,
            spent_versions: &spent,
            limits: &limits,
            proof_bytes: 128,
        };
        verify_transition(&vtx, &ctx_mid).unwrap();

        // Claiming before cliff fails.
        let ctx_early = VerifyContext { current_day: 100, ..ctx_mid };
        assert!(matches!(verify_transition(&vtx, &ctx_early), Err(KernelError::InvariantFailed(InvariantError::VestingLocked))));

        // Bond creation requires MOTE input backing the locked bond.
        let bs = BondState { operator_mote: 100_000, delegated_mote: 900_000, unbonding_mote: 0, unlock_day: 0, is_slashed: false };
        let bond_out = VersionedObject {
            id: domain_hash(b"BOND", &[b"1"]),
            version: 0,
            invariant_id: InvariantKind::Bond.digest(),
            ownership: Ownership::Owned(alice_pk),
            asset: None,
            payload: bs.encode(),
        };
        let b_mote_in = coin(b"bond-in", alice_pk, AssetId::mote(), 1_001_000, 0);
        let mut btx = Transition {
            chain_id_hash: cid,
            inputs: vec![b_mote_in],
            outputs: vec![bond_out],
            fee: DeclaredFee { base_fee: 600, service_fee: 400 },
            expiry_height: 10,
            authorizations: BTreeMap::new(),
        };
        sign_tx(&mut btx, &[&alice]);
        verify_transition(&btx, &ctx_early).unwrap();

        // Conjuring a bond out of thin air (no MOTE input) fails conservation.
        let mut fake_bond = btx.clone();
        fake_bond.inputs.clear();
        fake_bond.authorizations.clear();
        assert_eq!(verify_transition(&fake_bond, &ctx_early), Err(KernelError::ConservationViolated(AssetId::mote())));
    }
}
