//! Self-contained Goldilocks DEEP-ALI STARK/FRI prover (`v0.1-devnet`).
//!
//! Constructs an 8-row Algebraic Intermediate Representation (AIR) execution trace binding:
//! - Public invariant state limbs (`col 0`, `col 1`, `col 7`),
//! - Cryptographic transition/nullifier/PQ-signature commitment (`col 6`),
//! - Exact limb-wise witness subtraction with cyclic borrow constraint and booleanity check.
//!
//! Implements [`ProofBackend`] via [`HashStarkBackend`] so production circuits (e.g., Plonky3 or
//! Binius) can drop in without altering kernel, consensus, or CLI interfaces.

use std::fmt;

use mote_kernel::hash::{
    chain_id_hash, flat_merkle_tree, merkle_root_of_digests, Digest, Nullifier, OwnershipMode,
    StateObject, DEFAULT_CHAIN_ID,
};
use mote_kernel::pq_sig::{PqError, PqPublicKey, PqSignature};
use mote_kernel::predicate::{
    u256_checked_sub, u256_to_u32_limbs, InvariantId, LpBondAction, PredicateError,
    TransitionPayload, U256,
};
use mote_kernel::verifier::{
    compute_binding_column, eval_poly, evaluate_air_constraints, expected_public_columns,
    hash_fp_row, interpolate_on_trace_domain, intt, verify_stark_proof, Fp, FriLayerOpening,
    ProofBackend, StarkProof, StarkPublicInputs, StarkQueryOpening, Transcript, TransitionProof,
    VerifierError, COSET_SHIFT, DOMAIN_SIZE, FRI_ROUNDS, NUM_QUERIES, TRACE_COLS, TRACE_LEN,
};

use crate::witness::WitnessBundle;

/// Errors returned while generating a client-side transition or folding proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProverError {
    /// Prior witness failed inclusion verification.
    InvalidWitness,
    /// Post-quantum signature verification failed off-chain before proving.
    Signature(PqError),
    /// Invariant predicate rejected the proposed state transition.
    Predicate(PredicateError),
    /// Internal STARK construction failed (e.g., degree overflow or missing root of unity).
    StarkInternal(&'static str),
    /// Self-verification of newly produced proof failed.
    SelfVerifyFailed(VerifierError),
}

impl fmt::Display for ProverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWitness => write!(f, "prior state witness failed Merkle verification"),
            Self::Signature(e) => write!(f, "post-quantum signature invalid: {e}"),
            Self::Predicate(e) => write!(f, "invariant predicate rejected transition: {e}"),
            Self::StarkInternal(m) => write!(f, "STARK prover error: {m}"),
            Self::SelfVerifyFailed(e) => write!(f, "self-verification failed: {e}"),
        }
    }
}

impl std::error::Error for ProverError {}

impl From<PqError> for ProverError {
    fn from(value: PqError) -> Self {
        Self::Signature(value)
    }
}

impl From<PredicateError> for ProverError {
    fn from(value: PredicateError) -> Self {
        Self::Predicate(value)
    }
}

impl From<VerifierError> for ProverError {
    fn from(value: VerifierError) -> Self {
        Self::SelfVerifyFailed(value)
    }
}

/// Modular [`ProofBackend`] implementation using Mote's Goldilocks STARK/FRI prover & verifier.
#[derive(Clone, Copy, Default, Debug)]
pub struct HashStarkBackend;

impl ProofBackend for HashStarkBackend {
    fn name(&self) -> &'static str {
        "mote-goldilocks-stark-fri-v0.1-devnet"
    }

    fn verify(&self, proof: &StarkProof) -> Result<(), VerifierError> {
        verify_stark_proof(proof)
    }
}

type LimbSubColumns = (
    [Fp; TRACE_LEN],
    [Fp; TRACE_LEN],
    [Fp; TRACE_LEN],
    [Fp; TRACE_LEN],
);

/// Computes exact 8-limb witness arrays `(t2_diff, t3_borrow, t4_smaller, t5_larger)` satisfying
/// `t5[r] + t3[r] * 2^32 - t4[r] - t3[(r + 7) % 8] - t2[r] == 0` with `t3[r] in {0, 1}` and
/// `t3[7] == 0`.
fn build_limb_subtraction_columns(larger: U256, smaller: U256) -> Result<LimbSubColumns, ProverError> {
    let diff = u256_checked_sub(larger, smaller)
        .ok_or(ProverError::StarkInternal("expected larger >= smaller in trace"))?;
    let l_limbs = u256_to_u32_limbs(larger);
    let s_limbs = u256_to_u32_limbs(smaller);
    let d_limbs = u256_to_u32_limbs(diff);

    let mut t2 = [Fp::ZERO; TRACE_LEN];
    let mut t3 = [Fp::ZERO; TRACE_LEN];
    let mut t4 = [Fp::ZERO; TRACE_LEN];
    let mut t5 = [Fp::ZERO; TRACE_LEN];

    let base: u64 = 1u64 << 32;
    let mut prev_borrow: u64 = 0;
    for r in 0..TRACE_LEN {
        let lv = u64::from(l_limbs[r]);
        let sv = u64::from(s_limbs[r]);
        let borrow: u64 = if lv >= sv + prev_borrow { 0 } else { 1 };
        let expected_d = lv + borrow * base - sv - prev_borrow;
        if expected_d != u64::from(d_limbs[r]) {
            return Err(ProverError::StarkInternal("limb subtraction mismatch"));
        }
        t2[r] = Fp(expected_d);
        t3[r] = Fp(borrow);
        t4[r] = Fp(sv);
        t5[r] = Fp(lv);
        prev_borrow = borrow;
    }
    if prev_borrow != 0 {
        return Err(ProverError::StarkInternal("non-zero final borrow"));
    }
    Ok((t2, t3, t4, t5))
}

/// Generates a flat Merkle authentication path for `index` from a prebuilt layer table.
fn open_flat_tree(layers: &[Vec<Digest>], mut index: usize) -> Vec<Digest> {
    let mut path = Vec::with_capacity(layers.len().saturating_sub(1));
    for layer in layers.iter().take(layers.len().saturating_sub(1)) {
        path.push(layer[index ^ 1]);
        index >>= 1;
    }
    path
}

/// Computes polynomial coefficients of `f(X)` from coset evaluations `f(shift * w^i)`.
fn coset_interpolate(evals: &[Fp], shift: Fp, root: Fp) -> Result<Vec<Fp>, ProverError> {
    let mut coeffs = evals.to_vec();
    intt(&mut coeffs, root);
    let inv_shift = shift
        .inv()
        .ok_or(ProverError::StarkInternal("coset shift has no inverse"))?;
    let mut scale = Fp::ONE;
    for c in coeffs.iter_mut() {
        *c = c.mul(scale);
        scale = scale.mul(inv_shift);
    }
    Ok(coeffs)
}

/// Core Goldilocks DEEP-ALI STARK/FRI prover from a valid 8×8 execution trace and public inputs.
pub fn prove_stark_trace(
    public_inputs: StarkPublicInputs,
    trace: [[Fp; TRACE_LEN]; TRACE_COLS],
) -> Result<StarkProof, ProverError> {
    let g = Fp::root_of_unity(TRACE_LEN)
        .ok_or(ProverError::StarkInternal("missing trace root of unity"))?;
    let g_inv = g
        .inv()
        .ok_or(ProverError::StarkInternal("missing trace root inverse"))?;
    let w = Fp::root_of_unity(DOMAIN_SIZE)
        .ok_or(ProverError::StarkInternal("missing domain root of unity"))?;

    // Interpolate all 8 trace columns into degree < TRACE_LEN polynomials.
    let mut trace_polys = [[Fp::ZERO; TRACE_LEN]; TRACE_COLS];
    for c in 0..TRACE_COLS {
        trace_polys[c] = interpolate_on_trace_domain(&trace[c]);
    }
    let pub_col6 = public_inputs.binding_col6();
    let pub_polys = [
        interpolate_on_trace_domain(&public_inputs.pub_col0),
        interpolate_on_trace_domain(&public_inputs.pub_col1),
        interpolate_on_trace_domain(&pub_col6),
        interpolate_on_trace_domain(&public_inputs.pub_col7),
    ];

    // Evaluate all trace columns over coset domain D (no separate t3_prev leaf column).
    let mut domain_x = Vec::with_capacity(DOMAIN_SIZE);
    let mut trace_lde = Vec::with_capacity(DOMAIN_SIZE);
    let mut trace_leaves = Vec::with_capacity(DOMAIN_SIZE);

    for i in 0..DOMAIN_SIZE {
        let x = Fp(COSET_SHIFT).mul(w.pow(i as u64));
        domain_x.push(x);
        let mut row = [Fp::ZERO; TRACE_COLS];
        for c in 0..TRACE_COLS {
            row[c] = eval_poly(&trace_polys[c], x);
        }
        trace_leaves.push(hash_fp_row(&row));
        trace_lde.push(row);
    }

    let trace_tree = flat_merkle_tree(&trace_leaves)
        .map_err(|_| ProverError::StarkInternal("failed building trace Merkle tree"))?;
    let trace_root = trace_tree
        .last()
        .and_then(|l| l.first())
        .copied()
        .ok_or(ProverError::StarkInternal("empty trace Merkle tree"))?;

    // Replay Fiat-Shamir transcript identically to kernel::verifier.
    let mut tr = Transcript::new(b"MOTE-GOLDILOCKS-STARK-V1");
    public_inputs.absorb_into(&mut tr);
    tr.absorb_digest(b"trace_root", &trace_root);

    let mut alphas = [Fp::ZERO; 8];
    for (i, a) in alphas.iter_mut().enumerate() {
        *a = tr.challenge_fp(&[b'a', i as u8]);
    }

    // Evaluate quotient Q(x) = C(x) / Z_H(x) over domain D.
    let mut quot_lde = Vec::with_capacity(DOMAIN_SIZE);
    let mut quot_leaves = Vec::with_capacity(DOMAIN_SIZE);
    for i in 0..DOMAIN_SIZE {
        let x = domain_x[i];
        let t3_prev = eval_poly(&trace_polys[3], x.mul(g_inv));
        let c_x = evaluate_air_constraints(&trace_lde[i], t3_prev, &pub_polys, x, &alphas);
        let zh_inv = x
            .pow(TRACE_LEN as u64)
            .sub(Fp::ONE)
            .inv()
            .ok_or(ProverError::StarkInternal("vanishing polynomial zero on coset"))?;
        let q_x = c_x.mul(zh_inv);
        quot_lde.push(q_x);
        quot_leaves.push(hash_fp_row(&[q_x]));
    }

    // Interpolate Q(X) and verify its degree is strictly < TRACE_LEN.
    let quot_coeffs = coset_interpolate(&quot_lde, Fp(COSET_SHIFT), w)?;
    for &high_coeff in quot_coeffs.iter().skip(TRACE_LEN) {
        if high_coeff != Fp::ZERO {
            return Err(ProverError::StarkInternal(
                "AIR constraint failed to vanish on trace subgroup H",
            ));
        }
    }

    let quot_tree = flat_merkle_tree(&quot_leaves)
        .map_err(|_| ProverError::StarkInternal("failed building quotient Merkle tree"))?;
    let quot_root = quot_tree
        .last()
        .and_then(|l| l.first())
        .copied()
        .ok_or(ProverError::StarkInternal("empty quotient Merkle tree"))?;
    tr.absorb_digest(b"quot_root", &quot_root);

    // Sample out-of-domain point z disjoint from H and D.
    let mut z = tr.challenge_fp(b"ood_z");
    while z.pow(TRACE_LEN as u64) == Fp::ONE
        || z.pow(DOMAIN_SIZE as u64) == Fp(COSET_SHIFT).pow(DOMAIN_SIZE as u64)
    {
        z = tr.challenge_fp(b"ood_z_retry");
    }
    let z_shift = z.mul(g_inv);

    let mut ood_trace = [Fp::ZERO; TRACE_COLS];
    for c in 0..TRACE_COLS {
        ood_trace[c] = eval_poly(&trace_polys[c], z);
    }
    let ood_t3_prev = eval_poly(&trace_polys[3], z_shift);
    let ood_quotient = eval_poly(&quot_coeffs[..TRACE_LEN], z);

    tr.absorb_fps(b"ood_trace", &ood_trace);
    tr.absorb_fp(b"ood_t3_prev", ood_t3_prev);
    tr.absorb_fp(b"ood_quot", ood_quotient);

    // Sample DEEP linear combination coefficients and degree-correction challenge.
    let mut gammas = [Fp::ZERO; TRACE_COLS + 2];
    for (i, gm) in gammas.iter_mut().enumerate() {
        *gm = tr.challenge_fp(&[b'g', i as u8]);
    }
    let gamma_deg = tr.challenge_fp(b"g_deg");

    // Build layer-0 DEEP consistency polynomial evaluations on D.
    let mut layer0 = Vec::with_capacity(DOMAIN_SIZE);
    for i in 0..DOMAIN_SIZE {
        let x = domain_x[i];
        let denom = x
            .sub(z)
            .inv()
            .ok_or(ProverError::StarkInternal("OOD z collided with domain"))?;
        let denom_shift = x
            .sub(z_shift)
            .inv()
            .ok_or(ProverError::StarkInternal("shifted OOD z collided with domain"))?;
        let mut acc = Fp::ZERO;
        for c in 0..TRACE_COLS {
            acc = acc.add(gammas[c].mul(trace_lde[i][c].sub(ood_trace[c]).mul(denom)));
        }
        acc = acc.add(gammas[TRACE_COLS].mul(trace_lde[i][3].sub(ood_t3_prev).mul(denom_shift)));
        acc = acc.add(gammas[TRACE_COLS + 1].mul(quot_lde[i].sub(ood_quotient).mul(denom)));
        let scale = Fp::ONE.add(gamma_deg.mul(x));
        layer0.push(acc.mul(scale));
    }

    // Execute FRI folding rounds down to degree-0 constant.
    let two_inv = Fp(2)
        .inv()
        .ok_or(ProverError::StarkInternal("missing inverse of 2"))?;
    let mut cur_evals = layer0;
    let mut cur_domain = domain_x;
    let mut fri_layer_evals: Vec<Vec<Fp>> = Vec::with_capacity(FRI_ROUNDS - 1);
    let mut fri_layer_trees: Vec<Vec<Vec<Digest>>> = Vec::with_capacity(FRI_ROUNDS - 1);
    let mut fri_roots: Vec<Digest> = Vec::with_capacity(FRI_ROUNDS - 1);
    let mut fri_final_constant = Fp::ZERO;

    for r in 0..FRI_ROUNDS {
        let beta = tr.challenge_fp(&[b'b', r as u8]);
        let half = cur_evals.len() / 2;
        let mut next_evals = Vec::with_capacity(half);
        let mut next_domain = Vec::with_capacity(half);
        for i in 0..half {
            let x = cur_domain[i];
            let x_inv = x
                .inv()
                .ok_or(ProverError::StarkInternal("zero domain element in FRI"))?;
            let f_pos = cur_evals[i];
            let f_neg = cur_evals[i + half];
            let even = f_pos.add(f_neg).mul(two_inv);
            let odd = f_pos.sub(f_neg).mul(two_inv).mul(x_inv);
            next_evals.push(even.add(beta.mul(odd)));
            next_domain.push(x.square());
        }

        if r < FRI_ROUNDS - 1 {
            let leaves: Vec<Digest> = next_evals.iter().map(|&v| hash_fp_row(&[v])).collect();
            let tree = flat_merkle_tree(&leaves)
                .map_err(|_| ProverError::StarkInternal("failed building FRI layer tree"))?;
            let root = tree
                .last()
                .and_then(|l| l.first())
                .copied()
                .ok_or(ProverError::StarkInternal("empty FRI tree"))?;
            tr.absorb_digest(&[b'f', r as u8], &root);
            fri_roots.push(root);
            fri_layer_trees.push(tree);
            fri_layer_evals.push(next_evals.clone());
            cur_evals = next_evals;
            cur_domain = next_domain;
        } else {
            let c0 = next_evals
                .first()
                .copied()
                .ok_or(ProverError::StarkInternal("empty final FRI layer"))?;
            for &val in &next_evals {
                if val != c0 {
                    return Err(ProverError::StarkInternal(
                        "final FRI layer is not constant (degree bound exceeded)",
                    ));
                }
            }
            tr.absorb_fp(b"fri_final", c0);
            fri_final_constant = c0;
        }
    }

    // Generate Fiat-Shamir random query openings.
    let base_half = DOMAIN_SIZE / 2;
    let mut queries = Vec::with_capacity(NUM_QUERIES);
    for q_idx in 0..NUM_QUERIES {
        let index = tr.challenge_index(&[b'q', q_idx as u8], base_half);
        let pos_idx = index;
        let neg_idx = index + base_half;

        let mut fri_layers = Vec::with_capacity(FRI_ROUNDS - 1);
        let mut cur_pos = pos_idx;
        let mut cur_len = DOMAIN_SIZE;
        for r in 0..(FRI_ROUNDS - 1) {
            let next_len = cur_len / 2;
            let next_half = next_len / 2;
            let pair_idx = (cur_pos % next_len) % next_half;
            fri_layers.push(FriLayerOpening {
                value: fri_layer_evals[r][pair_idx],
                twin_value: fri_layer_evals[r][pair_idx + next_half],
                path: open_flat_tree(&fri_layer_trees[r], pair_idx),
                twin_path: open_flat_tree(&fri_layer_trees[r], pair_idx + next_half),
            });
            cur_pos = pair_idx;
            cur_len = next_len;
        }

        queries.push(StarkQueryOpening {
            index,
            trace_pos: trace_lde[pos_idx],
            trace_neg: trace_lde[neg_idx],
            quotient_pos: quot_lde[pos_idx],
            quotient_neg: quot_lde[neg_idx],
            trace_path_pos: open_flat_tree(&trace_tree, pos_idx),
            trace_path_neg: open_flat_tree(&trace_tree, neg_idx),
            quotient_path_pos: open_flat_tree(&quot_tree, pos_idx),
            quotient_path_neg: open_flat_tree(&quot_tree, neg_idx),
            fri_layers,
        });
    }

    let proof = StarkProof {
        public_inputs,
        trace_root,
        quotient_root: quot_root,
        ood_trace,
        ood_t3_prev,
        ood_quotient,
        fri_roots,
        fri_final_constant,
        queries,
    };

    // Always self-verify before returning to the caller.
    verify_stark_proof(&proof)?;
    Ok(proof)
}

/// Generates a v3 [`TransitionProof`] binding full `prior_object`/`next_object`, PQ signature
/// (bound to `DEFAULT_CHAIN_ID`), canonical `Nullifier::derive_for_object`, and toy STARK/FRI trace.
#[allow(clippy::too_many_arguments)]
pub fn prove_transition(
    witness: &WitnessBundle,
    next_object: StateObject,
    payload: TransitionPayload,
    ownership: OwnershipMode,
    fee: u64,
    signer_pk: &PqPublicKey,
    signature: &PqSignature,
) -> Result<TransitionProof, ProverError> {
    prove_transition_with_counterparty(
        witness,
        next_object,
        payload,
        ownership,
        fee,
        signer_pk,
        signature,
        None,
    )
}

/// Generates a v3 [`TransitionProof`] with optional bilateral counterparty signature
/// (bound to `DEFAULT_CHAIN_ID`).
#[allow(clippy::too_many_arguments)]
pub fn prove_transition_with_counterparty(
    witness: &WitnessBundle,
    next_object: StateObject,
    payload: TransitionPayload,
    ownership: OwnershipMode,
    fee: u64,
    signer_pk: &PqPublicKey,
    signature: &PqSignature,
    counterparty: Option<(PqPublicKey, PqSignature)>,
) -> Result<TransitionProof, ProverError> {
    let default_chain = chain_id_hash(DEFAULT_CHAIN_ID);
    prove_transition_with_chain(
        &default_chain,
        witness,
        next_object,
        payload,
        ownership,
        fee,
        signer_pk,
        signature,
        counterparty,
    )
}

/// Generates a v3 [`TransitionProof`] strictly bound to `chain_id_hash`.
#[allow(clippy::too_many_arguments)]
pub fn prove_transition_with_chain(
    chain_id_hash: &Digest,
    witness: &WitnessBundle,
    next_object: StateObject,
    payload: TransitionPayload,
    ownership: OwnershipMode,
    fee: u64,
    signer_pk: &PqPublicKey,
    signature: &PqSignature,
    counterparty: Option<(PqPublicKey, PqSignature)>,
) -> Result<TransitionProof, ProverError> {
    // 0. Item 5: Disable AMM swaps until atomic multi-object asset settlement lands.
    let invariant_id = payload.invariant_id();
    if matches!(payload, TransitionPayload::AmmSwap { .. })
        || invariant_id == InvariantId::AmmConstantProduct
    {
        return Err(ProverError::Predicate(PredicateError::AmmViolation(
            "AMM swaps disabled until atomic multi-object asset settlement is implemented",
        )));
    }

    // 1. Validate prior object Merkle witness and metadata consistency.
    witness.verify().map_err(|_| ProverError::InvalidWitness)?;
    if witness.object.invariant_id != invariant_id.as_u32()
        || next_object.invariant_id != invariant_id.as_u32()
        || witness.object.ownership != ownership
        || next_object.ownership != ownership
        || witness.object.id != next_object.id
        || witness.object.owner != next_object.owner
        || witness.object.counterparty != next_object.counterparty
        || witness.object.version.checked_add(1) != Some(next_object.version)
        || (ownership != OwnershipMode::Shared && witness.object.owner != signer_pk.key_hash())
    {
        return Err(ProverError::InvalidWitness);
    }
    let prior_commitment = witness.object.commitment();
    let next_commitment = next_object.commitment();
    let nullifier = Nullifier::derive_for_object(&witness.object);

    // 2. Verify post-quantum signature(s) over the canonical v3 chain-bound transition digest.
    let sign_msg = TransitionProof::sign_message(
        chain_id_hash,
        invariant_id,
        ownership,
        &witness.object.id,
        &prior_commitment,
        &next_commitment,
        &nullifier,
        fee,
    );
    signer_pk.verify(&sign_msg, signature)?;
    if ownership == OwnershipMode::Bilateral {
        let Some(expected_cp) = witness.object.counterparty else {
            return Err(ProverError::InvalidWitness);
        };
        let Some((cp_pk, cp_sig)) = &counterparty else {
            return Err(ProverError::InvalidWitness);
        };
        if cp_pk.key_hash() == signer_pk.key_hash() || cp_pk.key_hash() != expected_cp {
            return Err(ProverError::InvalidWitness);
        }
        cp_pk.verify(&sign_msg, cp_sig)?;
    } else if counterparty.is_some() || witness.object.counterparty.is_some() {
        return Err(ProverError::InvalidWitness);
    }
    let sig_commitment = signature.commitment(&signer_pk.key_hash(), &sign_msg);

    // 3. Enforce exact invariant predicate and verify prior/next payloads match StateObjects.
    let (prior_encoded, next_encoded) = match &payload {
        TransitionPayload::Token { prior, next, .. } => (prior.encode(), next.encode()),
        TransitionPayload::AmmSwap { prior, next, .. } => (prior.encode(), next.encode()),
        TransitionPayload::LpBond { prior, next, .. } => (prior.encode(), next.encode()),
    };
    if witness.object.payload != prior_encoded || next_object.payload != next_encoded {
        return Err(ProverError::InvalidWitness);
    }
    payload.check()?;

    // 4. Construct public columns and witness limb-subtraction trace.
    let (pub_col0, pub_col1, pub_col7) = expected_public_columns(&payload);
    let (larger, smaller) = match payload {
        TransitionPayload::Token { prior, next, .. } => {
            let p_tot = prior
                .balance_a
                .checked_add(prior.balance_b)
                .ok_or(ProverError::InvalidWitness)?;
            let n_tot = next
                .balance_a
                .checked_add(next.balance_b)
                .ok_or(ProverError::InvalidWitness)?;
            (U256 { lo: p_tot, hi: 0 }, U256 { lo: n_tot, hi: 0 })
        }
        TransitionPayload::AmmSwap { prior, next, .. } => (next.k(), prior.k()),
        TransitionPayload::LpBond {
            prior,
            next,
            action,
        } => {
            let p_tot = prior.total_slashable()?;
            let n_tot = next.total_slashable()?;
            match action {
                LpBondAction::Deposit(_) => (U256 { lo: n_tot, hi: 0 }, U256 { lo: p_tot, hi: 0 }),
                LpBondAction::RequestUnbond(_)
                | LpBondAction::FinalizeUnbond(_)
                | LpBondAction::Slash(_) => (U256 { lo: p_tot, hi: 0 }, U256 { lo: n_tot, hi: 0 }),
            }
        }
    };
    let (t2, t3, t4, t5) = build_limb_subtraction_columns(larger, smaller)?;
    let col6 = compute_binding_column(
        invariant_id,
        &prior_commitment,
        &next_commitment,
        &nullifier,
        &sig_commitment,
        fee,
    );

    let public_inputs = StarkPublicInputs {
        invariant_id,
        prior_commitment,
        next_commitment,
        nullifier,
        sig_commitment,
        fee,
        pub_col0,
        pub_col1,
        pub_col7,
    };
    let trace = [pub_col0, pub_col1, t2, t3, t4, t5, col6, pub_col7];
    let stark_proof = prove_stark_trace(public_inputs, trace)?;

    Ok(TransitionProof {
        invariant_id,
        ownership,
        object_id: witness.object.id,
        leaf_index: witness.leaf_index,
        prior_object: witness.object.clone(),
        next_object,
        prior_commitment,
        next_commitment,
        nullifier,
        signer_pk: *signer_pk,
        signature: signature.clone(),
        counterparty,
        sig_commitment,
        fee,
        merkle_proof: witness.merkle_proof.clone(),
        payload,
        stark_proof,
    })
}

/// Generates a recursive block-folding [`StarkProof`] binding `prev_state_root -> state_root`,
/// `batch_merkle_root`, `quorum_cert_digest`, `height`, `block_txs`, and `total_txs`.
#[allow(clippy::too_many_arguments)]
pub fn prove_folding_step(
    height: u64,
    prev_state_root: Digest,
    state_root: Digest,
    prev_block_proof_hash: Digest,
    batch_merkle_root: Digest,
    quorum_cert_digest: Digest,
    block_txs: u64,
    total_txs: u64,
) -> Result<StarkProof, ProverError> {
    let prev_total = total_txs
        .checked_sub(block_txs)
        .ok_or(ProverError::StarkInternal("block_txs exceeds total_txs"))?;

    let mut pub_col0 = [Fp::ZERO; TRACE_LEN];
    let mut pub_col1 = [Fp::ZERO; TRACE_LEN];
    let mut pub_col7 = [Fp::ZERO; TRACE_LEN];

    let batch_hash = merkle_root_of_digests(&[prev_block_proof_hash, batch_merkle_root]);
    for i in 0..TRACE_LEN {
        let base = i * 4;
        pub_col0[i] = Fp(u64::from(u32::from_le_bytes([
            prev_block_proof_hash.0[base],
            prev_block_proof_hash.0[base + 1],
            prev_block_proof_hash.0[base + 2],
            prev_block_proof_hash.0[base + 3],
        ])));
        pub_col1[i] = Fp(u64::from(u32::from_le_bytes([
            batch_hash.0[base],
            batch_hash.0[base + 1],
            batch_hash.0[base + 2],
            batch_hash.0[base + 3],
        ])));
    }
    pub_col7[0] = Fp(u64::from(InvariantId::FoldingStep.as_u32()));
    pub_col7[1] = Fp(height);
    pub_col7[2] = Fp(total_txs);
    pub_col7[3] = Fp(block_txs);

    let (t2, t3, t4, t5) = build_limb_subtraction_columns(
        U256 {
            lo: u128::from(total_txs),
            hi: 0,
        },
        U256 {
            lo: u128::from(prev_total),
            hi: 0,
        },
    )?;

    let nullifier = Nullifier(batch_merkle_root);
    let col6 = compute_binding_column(
        InvariantId::FoldingStep,
        &prev_state_root,
        &state_root,
        &nullifier,
        &quorum_cert_digest,
        block_txs,
    );

    let public_inputs = StarkPublicInputs {
        invariant_id: InvariantId::FoldingStep,
        prior_commitment: prev_state_root,
        next_commitment: state_root,
        nullifier,
        sig_commitment: quorum_cert_digest,
        fee: block_txs,
        pub_col0,
        pub_col1,
        pub_col7,
    };
    let trace = [pub_col0, pub_col1, t2, t3, t4, t5, col6, pub_col7];
    prove_stark_trace(public_inputs, trace)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::witness::LocalStateStore;
    use mote_kernel::hash::{domain_hash, StateObject};
    use mote_kernel::pq_sig::PqKeypair;
    use mote_kernel::predicate::{AmmPoolState, TokenState};
    use mote_kernel::verifier::verify_transition;

    #[allow(clippy::too_many_arguments)]
    fn sign_tx_for_test(
        kp: &mut PqKeypair,
        inv: InvariantId,
        ownership: OwnershipMode,
        obj_id: &Digest,
        prior_comm: &Digest,
        next_comm: &Digest,
        nullifier: &Nullifier,
        fee: u64,
    ) -> PqSignature {
        let msg = TransitionProof::sign_message(
            &chain_id_hash(DEFAULT_CHAIN_ID),
            inv,
            ownership,
            obj_id,
            prior_comm,
            next_comm,
            nullifier,
            fee,
        );
        kp.sign(&msg).unwrap()
    }

    #[test]
    fn stark_prove_and_verify_token_plus_negative_tamper_tests() {
        let mut kp = PqKeypair::from_seed([0x55u8; 32], 3).unwrap();
        let pk = kp.public_key();
        let prior = TokenState {
            balance_a: 1_000_000,
            balance_b: 2_000_000,
            total_supply: 3_000_000,
        };
        let next = TokenState {
            balance_a: 900_000,
            balance_b: 2_100_000,
            total_supply: 3_000_000,
        };
        let obj = StateObject {
            id: domain_hash(b"TOK", &[b"tamper-suite"]),
            owner: pk.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: prior.encode(),
        };
        let mut next_obj = obj.clone();
        next_obj.version = 1;
        next_obj.payload = next.encode();

        let mut store = LocalStateStore::new(8).unwrap();
        let root = store.put_object(0, obj.clone()).unwrap();
        let witness = store.build_witness(0).unwrap();
        let nullifier = Nullifier::derive_for_object(&obj);
        let sig = sign_tx_for_test(
            &mut kp,
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            100,
        );
        let payload = TransitionPayload::Token {
            prior,
            next,
            fee_burned: 0,
        };

        let tx = prove_transition(
            &witness,
            next_obj.clone(),
            payload,
            OwnershipMode::Owned,
            100,
            &pk,
            &sig,
        )
        .unwrap();

        let backend = HashStarkBackend;
        assert!(verify_transition(&tx, &root, &backend).is_ok());

        // Cross-chain replay must fail.
        assert!(mote_kernel::verifier::verify_transition_with_context(
            &tx,
            &root,
            &std::collections::BTreeSet::new(),
            mote_kernel::verifier::VerifyContext::for_chain("mote-other-chain"),
            &backend,
        )
        .is_err());

        // Negative 1: mutating a single byte of the FRI final constant must fail.
        let mut bad_fri = tx.clone();
        bad_fri.stark_proof.fri_final_constant =
            bad_fri.stark_proof.fri_final_constant.add(Fp::ONE);
        assert!(verify_transition(&bad_fri, &root, &backend).is_err());

        // Negative 2: mutating a single byte of the Merkle witness must fail.
        let mut bad_witness = tx.clone();
        bad_witness.merkle_proof.siblings[0].0[0] ^= 0x01;
        assert!(verify_transition(&bad_witness, &root, &backend).is_err());

        // Negative 3: mutating a trace query value must fail.
        let mut bad_query = tx.clone();
        bad_query.stark_proof.queries[0].trace_pos[2] =
            bad_query.stark_proof.queries[0].trace_pos[2].add(Fp::ONE);
        assert!(verify_transition(&bad_query, &root, &backend).is_err());

        // Negative 4: violating supply conservation must be rejected by prover.
        let bad_next = TokenState {
            balance_a: 900_000,
            balance_b: 2_200_000,
            total_supply: 3_100_000,
        };
        let mut bad_next_obj = obj.clone();
        bad_next_obj.version = 1;
        bad_next_obj.payload = bad_next.encode();
        let bad_sig = sign_tx_for_test(
            &mut kp,
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj.id,
            &obj.commitment(),
            &bad_next_obj.commitment(),
            &nullifier,
            100,
        );
        assert!(prove_transition(
            &witness,
            bad_next_obj,
            TransitionPayload::Token {
                prior,
                next: bad_next,
                fee_burned: 0,
            },
            OwnershipMode::Owned,
            100,
            &pk,
            &bad_sig,
        )
        .is_err());

        // Negative 5: forged PQ signature must be rejected by prover AND verifier.
        let mut forged_sig = sig;
        forged_sig.wots_sig[0][0] ^= 0xFF;
        assert!(prove_transition(
            &witness,
            next_obj,
            payload,
            OwnershipMode::Owned,
            100,
            &pk,
            &forged_sig,
        )
        .is_err());

        let mut bad_tx_sig = tx.clone();
        bad_tx_sig.signature.wots_sig[0][0] ^= 0xFF;
        assert!(verify_transition(&bad_tx_sig, &root, &backend).is_err());

        // Negative 6: mutating prior_object / next_object payload breaks verifier binding.
        let mut bad_obj = tx.clone();
        bad_obj.next_object.version += 1;
        assert!(verify_transition(&bad_obj, &root, &backend).is_err());

        // Negative 7: spent nullifier replay is rejected.
        let mut spent = std::collections::BTreeSet::new();
        spent.insert(tx.nullifier);
        assert!(mote_kernel::verifier::verify_transition_with_context(
            &tx,
            &root,
            &spent,
            mote_kernel::verifier::VerifyContext::default(),
            &backend,
        )
        .is_err());
    }

    #[test]
    fn stark_prove_and_verify_token_transfer_and_bilateral_pinning() {
        let mut kp = PqKeypair::from_seed([0x66u8; 32], 3).unwrap();
        let pk = kp.public_key();
        let prior = TokenState {
            balance_a: 10_000,
            balance_b: 5_000,
            total_supply: 15_000,
        };
        let next = TokenState {
            balance_a: 7_930,
            balance_b: 7_000,
            total_supply: 14_930,
        };
        let obj = StateObject {
            id: domain_hash(b"TOK", &[b"alice"]),
            owner: pk.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: prior.encode(),
        };
        let mut next_obj = obj.clone();
        next_obj.version = 1;
        next_obj.payload = next.encode();

        let mut store = LocalStateStore::new(8).unwrap();
        let root = store.put_object(2, obj.clone()).unwrap();
        let witness = store.build_witness(2).unwrap();
        let nullifier = Nullifier::derive_for_object(&obj);
        let sig = sign_tx_for_test(
            &mut kp,
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            100,
        );
        let tx = prove_transition(
            &witness,
            next_obj,
            TransitionPayload::Token {
                prior,
                next,
                fee_burned: 70,
            },
            OwnershipMode::Owned,
            100,
            &pk,
            &sig,
        )
        .unwrap();
        assert!(verify_transition(&tx, &root, &HashStarkBackend).is_ok());

        // Adversarial: non-owner cannot mutate Owned object even with valid signature.
        let mut other_kp = PqKeypair::from_seed([0x99u8; 32], 3).unwrap();
        let mut bad_owner_tx = tx;
        let msg = TransitionProof::sign_message(
            &chain_id_hash(DEFAULT_CHAIN_ID),
            bad_owner_tx.invariant_id,
            bad_owner_tx.ownership,
            &bad_owner_tx.object_id,
            &bad_owner_tx.prior_commitment,
            &bad_owner_tx.next_commitment,
            &bad_owner_tx.nullifier,
            bad_owner_tx.fee,
        );
        bad_owner_tx.signer_pk = other_kp.public_key();
        bad_owner_tx.signature = other_kp.sign(&msg).unwrap();
        bad_owner_tx.sig_commitment = bad_owner_tx
            .signature
            .commitment(&bad_owner_tx.signer_pk.key_hash(), &msg);
        assert!(verify_transition(&bad_owner_tx, &root, &HashStarkBackend).is_err());

        // Bilateral pinning: only the pinned counterparty may co-sign.
        let mut bob_kp = PqKeypair::from_seed([0x71u8; 32], 3).unwrap();
        let mut mallory_kp = PqKeypair::from_seed([0x72u8; 32], 3).unwrap();
        let bilat_prior = StateObject {
            id: domain_hash(b"TOK", &[b"bilat"]),
            owner: pk.key_hash(),
            counterparty: Some(bob_kp.key_hash()),
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Bilateral,
            version: 0,
            payload: prior.encode(),
        };
        let bilat_next = StateObject {
            version: 1,
            payload: next.encode(),
            ..bilat_prior.clone()
        };
        let b_root = store.put_object(3, bilat_prior.clone()).unwrap();
        let b_wit = store.build_witness(3).unwrap();
        let b_null = Nullifier::derive_for_object(&bilat_prior);
        let b_msg = TransitionProof::sign_message(
            &chain_id_hash(DEFAULT_CHAIN_ID),
            InvariantId::TokenConservation,
            OwnershipMode::Bilateral,
            &bilat_prior.id,
            &bilat_prior.commitment(),
            &bilat_next.commitment(),
            &b_null,
            0,
        );
        let owner_sig = kp.sign(&b_msg).unwrap();
        let mallory_sig = mallory_kp.sign(&b_msg).unwrap();
        let bob_sig = bob_kp.sign(&b_msg).unwrap();
        let payload = TransitionPayload::Token {
            prior,
            next,
            fee_burned: 70,
        };
        assert!(prove_transition_with_counterparty(
            &b_wit,
            bilat_next.clone(),
            payload,
            OwnershipMode::Bilateral,
            0,
            &pk,
            &owner_sig,
            Some((mallory_kp.public_key(), mallory_sig)),
        )
        .is_err());
        let ok_bilat = prove_transition_with_counterparty(
            &b_wit,
            bilat_next,
            payload,
            OwnershipMode::Bilateral,
            0,
            &pk,
            &owner_sig,
            Some((bob_kp.public_key(), bob_sig)),
        )
        .unwrap();
        assert!(verify_transition(&ok_bilat, &b_root, &HashStarkBackend).is_ok());
    }

    #[test]
    fn stark_lp_bond_blocks_unauthorized_slash_and_spoofed_epoch() {
        let mut owner_kp = PqKeypair::from_seed([0x41u8; 32], 3).unwrap();
        let owner_pk = owner_kp.public_key();
        let prior = mote_kernel::predicate::LpBondState {
            active_bond: 1_000,
            unbonding_amount: 0,
            unlock_epoch: 0,
            current_epoch: 2,
            is_slashed: false,
        };
        let next_slash = mote_kernel::predicate::LpBondState {
            active_bond: 500,
            unbonding_amount: 0,
            unlock_epoch: 0,
            current_epoch: 2,
            is_slashed: true,
        };
        let obj = StateObject {
            id: domain_hash(b"LP", &[b"1"]),
            owner: owner_pk.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::LpCooldownBond.as_u32(),
            ownership: OwnershipMode::Shared,
            version: 0,
            payload: prior.encode(),
        };
        let mut next_obj = obj.clone();
        next_obj.version = 1;
        next_obj.payload = next_slash.encode();
        let mut store = LocalStateStore::new(8).unwrap();
        let root = store.put_object(0, obj.clone()).unwrap();
        let witness = store.build_witness(0).unwrap();
        let nullifier = Nullifier::derive_for_object(&obj);
        let sig = sign_tx_for_test(
            &mut owner_kp,
            InvariantId::LpCooldownBond,
            OwnershipMode::Shared,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            10,
        );
        let tx = prove_transition(
            &witness,
            next_obj,
            TransitionPayload::LpBond {
                prior,
                next: next_slash,
                action: LpBondAction::Slash(500),
            },
            OwnershipMode::Shared,
            10,
            &owner_pk,
            &sig,
        )
        .unwrap();

        // User-level verification (allow_lp_slash = false) MUST reject Slash.
        assert!(verify_transition(&tx, &root, &HashStarkBackend).is_err());

        // Even with allow_lp_slash = true, spoofed epoch must be rejected.
        let spent = std::collections::BTreeSet::new();
        assert!(mote_kernel::verifier::verify_transition_with_context(
            &tx,
            &root,
            &spent,
            mote_kernel::verifier::VerifyContext {
                chain_id_hash: chain_id_hash(DEFAULT_CHAIN_ID),
                expected_epoch: Some(9),
                allow_lp_slash: true,
            },
            &HashStarkBackend,
        )
        .is_err());
        assert!(mote_kernel::verifier::verify_transition_with_context(
            &tx,
            &root,
            &spent,
            mote_kernel::verifier::VerifyContext {
                chain_id_hash: chain_id_hash(DEFAULT_CHAIN_ID),
                expected_epoch: Some(2),
                allow_lp_slash: true,
            },
            &HashStarkBackend,
        )
        .is_ok());
    }

    #[test]
    fn stark_nonzero_borrow_and_folding_step_roundtrip() {
        let mut kp = PqKeypair::from_seed([0x7Au8; 32], 2).unwrap();
        let pk = kp.public_key();
        let (_, forced_b, _, _) = build_limb_subtraction_columns(
            U256 {
                lo: (1u128 << 32) + 5,
                hi: 0,
            },
            U256 { lo: 10, hi: 0 },
        )
        .unwrap();
        assert_eq!(forced_b[0], Fp::ONE);
        assert_eq!(forced_b[7], Fp::ZERO);

        let prior = TokenState {
            balance_a: (1u128 << 32) + 50,
            balance_b: 500,
            total_supply: (1u128 << 32) + 550,
        };
        let next = TokenState {
            balance_a: (1u128 << 32) + 40,
            balance_b: 510,
            total_supply: (1u128 << 32) + 550,
        };
        let obj = StateObject {
            id: domain_hash(b"TOK", &[b"borrow"]),
            owner: pk.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: prior.encode(),
        };
        let mut next_obj = obj.clone();
        next_obj.version = 1;
        next_obj.payload = next.encode();

        let mut store = LocalStateStore::new(8).unwrap();
        let root = store.put_object(0, obj.clone()).unwrap();
        let witness = store.build_witness(0).unwrap();
        let nullifier = Nullifier::derive_for_object(&obj);
        let sig = sign_tx_for_test(
            &mut kp,
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            50,
        );
        let tx = prove_transition(
            &witness,
            next_obj.clone(),
            TransitionPayload::Token {
                prior,
                next,
                fee_burned: 0,
            },
            OwnershipMode::Owned,
            50,
            &pk,
            &sig,
        )
        .unwrap();
        assert!(verify_transition(&tx, &root, &HashStarkBackend).is_ok());

        // Folding step with non-trivial height and tx counts.
        let fold_proof = prove_folding_step(
            5,
            root,
            next_obj.commitment(),
            domain_hash(b"PREV", &[b"4"]),
            domain_hash(b"BATCH", &[b"5"]),
            domain_hash(b"QC", &[b"5"]),
            3,
            18,
        )
        .unwrap();
        assert!(verify_stark_proof(&fold_proof).is_ok());
    }

    #[test]
    fn item5_amm_swaps_are_disabled() {
        let mut kp = PqKeypair::from_seed([0x77u8; 32], 3).unwrap();
        let pk = kp.public_key();
        let prior = AmmPoolState {
            reserve_x: 1_000_000,
            reserve_y: 2_000_000,
            fee_bps: 30,
            lp_shares: 100_000,
        };
        let next = AmmPoolState {
            reserve_x: 1_100_000,
            reserve_y: 1_818_678,
            fee_bps: 30,
            lp_shares: 100_000,
        };
        let obj = StateObject {
            id: domain_hash(b"POOL", &[b"disabled"]),
            owner: pk.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::AmmConstantProduct.as_u32(),
            ownership: OwnershipMode::Shared,
            version: 0,
            payload: prior.encode(),
        };
        let mut next_obj = obj.clone();
        next_obj.version = 1;
        next_obj.payload = next.encode();
        let mut store = LocalStateStore::new(8).unwrap();
        let root = store.put_object(0, obj.clone()).unwrap();
        let witness = store.build_witness(0).unwrap();
        let nullifier = Nullifier::derive_for_object(&obj);
        let sig = sign_tx_for_test(
            &mut kp,
            InvariantId::AmmConstantProduct,
            OwnershipMode::Shared,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            100,
        );
        let payload = TransitionPayload::AmmSwap {
            prior,
            next,
            dx_in: 100_000,
        };
        let proved = prove_transition(
            &witness,
            next_obj,
            payload,
            OwnershipMode::Shared,
            100,
            &pk,
            &sig,
        );
        let rejected = match proved {
            Err(_) => true,
            Ok(tx) => verify_transition(&tx, &root, &HashStarkBackend).is_err(),
        };
        assert!(
            rejected,
            "AmmSwap was accepted despite non-atomic input/output assets!"
        );
    }
}
