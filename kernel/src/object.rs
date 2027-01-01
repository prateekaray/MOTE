//! Versioned objects, multi-object transitions, and the 5 kernel validity checks (§2).
//!
//! A transition is valid iff the kernel confirms all five rules:
//! 1. **Conservation:** per asset, `inputs + minted == outputs + fee + burned`.
//!    Only the asset's own invariant may mint or burn it.
//! 2. **Authorization:** every owned input has a valid SLH-DSA signature bound to
//!    `chain_id_hash`, the exact inputs and outputs, and an `expiry_height`.
//! 3. **No replay:** each `(object_id, version)` input is consumed at most once.
//! 4. **Invariants:** every touched object satisfies its immutable rule before and after,
//!    and pool `total_lp`/reserve deltas match actual LP and asset flows.
//! 5. **Resource limits:** object count, payload size, and fee bounds are enforced.

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{domain_hash, Digest};
use crate::invariant::{
    check_pool_create, check_pool_invariant, InvariantError, InvariantKind, PoolState,
    TokenPayload, VestingState, MIN_LOCKED_LP,
};
use crate::slh_dsa::{verify_slh, SlhPublicKey, SlhSignature};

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
/// The `authorizations` map is intentionally separate from the public body digest
/// so transaction proofs can keep raw signatures as private witnesses (§4).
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
    /// Optional explicit `(asset, mint_or_burn)` note authorized strictly by that asset's invariant.
    pub pool_assets: Option<(AssetId, AssetId)>,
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
    /// Duplicate input `(object_id, version)` or already spent (§2.3).
    ReplayDetected(Digest, u64),
    /// Required owner authorization missing or invalid (§2.2).
    Unauthorized(Digest),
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
    /// Current epoch day index (for vesting transitions).
    pub current_day: u64,
    /// Already-spent `(object_id, version)` set.
    pub spent_versions: &'a BTreeSet<(Digest, u64)>,
    /// Resource limits enforced for this block.
    pub limits: &'a ResourceLimits,
    /// Proof envelope byte size (if accompanied by a proof).
    pub proof_bytes: usize,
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
                let asset = inp
                    .asset
                    .ok_or(KernelError::InvariantFailed(InvariantError::MalformedPayload(
                        "token missing asset",
                    )))?;
                let tok = TokenPayload::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
                let entry = in_assets.entry(asset).or_insert(0);
                *entry = entry
                    .checked_add(tok.amount)
                    .ok_or(KernelError::ConservationViolated(asset))?;
            }
            InvariantKind::Pool => {
                let ps = PoolState::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
                ps.check_valid().map_err(KernelError::InvariantFailed)?;
            }
            InvariantKind::Vesting => {
                let _ = VestingState::decode(&inp.payload).map_err(KernelError::InvariantFailed)?;
            }
            InvariantKind::Bond => {}
        }
    }

    // Track outputs, check immutable invariant IDs, versions, and accumulate output assets.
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
            let expected_ver = prev
                .version
                .checked_add(1)
                .ok_or(KernelError::InvalidVersion)?;
            if out.version != expected_ver {
                return Err(KernelError::InvalidVersion);
            }
        } else if out.version != 0 {
            return Err(KernelError::InvalidVersion);
        }

        match kind {
            InvariantKind::Token => {
                let asset = out
                    .asset
                    .ok_or(KernelError::InvariantFailed(InvariantError::MalformedPayload(
                        "token missing asset",
                    )))?;
                let tok = TokenPayload::decode(&out.payload).map_err(KernelError::InvariantFailed)?;
                let entry = out_assets.entry(asset).or_insert(0);
                *entry = entry
                    .checked_add(tok.amount)
                    .ok_or(KernelError::ConservationViolated(asset))?;
            }
            InvariantKind::Pool => {
                let next_ps = PoolState::decode(&out.payload).map_err(KernelError::InvariantFailed)?;
                let (ax, ay) = tx
                    .pool_assets
                    .ok_or(KernelError::InvariantFailed(InvariantError::PoolFlowMismatch))?;
                let lp_asset = AssetId::lp_for_pool(&out.id);
                if let Some(prev) = inputs_by_id.get(&out.id) {
                    let prev_ps =
                        PoolState::decode(&prev.payload).map_err(KernelError::InvariantFailed)?;
                    // 4. Exact §3 PoolInvariant predicate.
                    check_pool_invariant(&prev_ps, &next_ps).map_err(KernelError::InvariantFailed)?;
                    // Bind LP supply change and reserve deltas to real asset flows (§3).
                    let d_lp = crate::invariant::checked_delta(prev_ps.total_lp, next_ps.total_lp)
                        .map_err(KernelError::InvariantFailed)?;
                    let d_x = crate::invariant::checked_delta(prev_ps.reserve_x, next_ps.reserve_x)
                        .map_err(KernelError::InvariantFailed)?;
                    let d_y = crate::invariant::checked_delta(prev_ps.reserve_y, next_ps.reserve_y)
                        .map_err(KernelError::InvariantFailed)?;
                    if d_lp != 0 {
                        *lp_delta_allowed.entry(lp_asset).or_insert(0) += d_lp;
                    }
                    *pool_reserve_delta_x.entry(ax).or_insert(0) += d_x;
                    *pool_reserve_delta_y.entry(ay).or_insert(0) += d_y;
                } else {
                    // Separate pool creation rule permanently locking MIN_LOCKED_LP.
                    check_pool_create(&next_ps, MIN_LOCKED_LP)
                        .map_err(KernelError::InvariantFailed)?;
                    let d_lp = i128::try_from(next_ps.total_lp)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    let d_x = i128::try_from(next_ps.reserve_x)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    let d_y = i128::try_from(next_ps.reserve_y)
                        .map_err(|_| KernelError::InvariantFailed(InvariantError::Overflow))?;
                    *lp_delta_allowed.entry(lp_asset).or_insert(0) += d_lp;
                    *pool_reserve_delta_x.entry(ax).or_insert(0) += d_x;
                    *pool_reserve_delta_y.entry(ay).or_insert(0) += d_y;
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
                }
            }
            InvariantKind::Bond => {}
        }
    }

    // 1. Conservation (§2.1): for every asset, `inputs == outputs + fees + pool_reserve_delta`,
    //    and LP share mint/burn matches the pool object's `total_lp` delta exactly.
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
        let pool_reserve_d = pool_reserve_delta_x
            .get(&asset)
            .copied()
            .unwrap_or(0)
            .checked_add(pool_reserve_delta_y.get(&asset).copied().unwrap_or(0))
            .ok_or(KernelError::ConservationViolated(asset))?;
        let lp_mint_d = lp_delta_allowed.get(&asset).copied().unwrap_or(0);

        // `in_sum + lp_mint_d == out_sum + fee_out + pool_reserve_d`
        let lhs = i128::try_from(in_sum)
            .ok()
            .and_then(|v| v.checked_add(lp_mint_d))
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
    fn multi_object_atomic_pool_swap_moves_both_assets_and_enforces_all_5_checks() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let trader = SlhKeypair::from_seed([7u8; 32]);
        let trader_pk = trader.key_hash();
        let pool_id = domain_hash(b"TEST:POOL", &[b"MOTE-USDC"]);

        let pool_prev = PoolState {
            reserve_x: 1_000_000,
            reserve_y: 2_000_000,
            total_lp: 1_000_000,
        };
        let in_x: u128 = 10_000;
        let out_y: u128 = 19_743;
        let pool_next = PoolState {
            reserve_x: pool_prev.reserve_x + in_x,
            reserve_y: pool_prev.reserve_y - out_y,
            total_lp: pool_prev.total_lp,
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
            pool_assets: Some((AssetId::mote(), AssetId::usdc())),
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

        // Wrong chain ID rejected.
        let other_cid = chain_id_hash("other-chain");
        let bad_ctx = VerifyContext {
            chain_id_hash: &other_cid,
            ..ctx
        };
        assert_eq!(verify_transition(&tx, &bad_ctx), Err(KernelError::ChainIdMismatch));

        // Expired tx rejected.
        let exp_ctx = VerifyContext {
            current_height: 11,
            ..ctx
        };
        assert_eq!(verify_transition(&tx, &exp_ctx), Err(KernelError::Expired));

        // Replay rejected.
        let mut spent2 = BTreeSet::new();
        spent2.insert(tx.inputs[1].version_key());
        let rep_ctx = VerifyContext {
            spent_versions: &spent2,
            ..ctx
        };
        assert!(matches!(
            verify_transition(&tx, &rep_ctx),
            Err(KernelError::ReplayDetected(_, _))
        ));

        // Missing signature rejected.
        let mut unsigned = tx.clone();
        unsigned.authorizations.clear();
        assert!(matches!(
            verify_transition(&unsigned, &ctx),
            Err(KernelError::Unauthorized(_))
        ));

        // Fake asset flow (claiming extra USDC out without pool reserve drop) rejected.
        let mut inflated = tx.clone();
        inflated.outputs[1].payload = TokenPayload { amount: out_y + 1 }.encode();
        inflated.authorizations.clear();
        sign_tx(&mut inflated, &[&trader]);
        assert!(matches!(
            verify_transition(&inflated, &ctx),
            Err(KernelError::ConservationViolated(_))
        ));

        // Attempted invariant upgrade rejected.
        let mut upgraded = tx.clone();
        upgraded.outputs[0].invariant_id = InvariantKind::Token.digest();
        upgraded.authorizations.clear();
        sign_tx(&mut upgraded, &[&trader]);
        assert_eq!(
            verify_transition(&upgraded, &ctx),
            Err(KernelError::InvariantUpgradeAttempt)
        );
    }
}
