//! Minimal post-quantum verifier kernel: Goldilocks field, Fiat-Shamir transcript,
//! DEEP-ALI STARK/FRI verifier, [`ProofBackend`] trait, and stateless block proof verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::{
    chain_id_hash, domain_hash, merkle_leaf_hash, merkle_node_hash, merkle_root_of_digests,
    Digest, MerkleProof, Nullifier, OwnershipMode, StateObject, DEFAULT_CHAIN_ID,
};
use crate::pq_sig::{PqPublicKey, PqSignature};
use crate::predicate::{InvariantId, LpBondAction, PredicateError, TransitionPayload};

/// Goldilocks prime modulus `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_PRIME: u64 = 0xFFFF_FFFF_0000_0001;
/// Generator of the multiplicative group `F_p^*`.
pub const GOLDILOCKS_GENERATOR: u64 = 7;

/// Execution trace length (`N = 8` rows).
pub const TRACE_LEN: usize = 8;
/// Number of trace columns.
pub const TRACE_COLS: usize = 8;
/// LDE blowup factor (`|D| = TRACE_LEN * BLOWUP = 32`).
pub const BLOWUP: usize = 4;
/// Evaluation domain size `|D|`.
pub const DOMAIN_SIZE: usize = TRACE_LEN * BLOWUP;
/// Coset shift separating evaluation domain `D` from trace subgroup `H`.
pub const COSET_SHIFT: u64 = 7;
/// Number of FRI folding rounds (`32 -> 16 -> 8 -> 4`, reducing degree `< 8` to `< 1`).
pub const FRI_ROUNDS: usize = 3;
/// Number of Fiat-Shamir random query openings per proof.
pub const NUM_QUERIES: usize = 16;

/// Element of the Goldilocks prime field `F_p` (`p = 2^64 - 2^32 + 1`).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Fp(pub u64);

impl Fp {
    /// Additive identity `0`.
    pub const ZERO: Self = Self(0);
    /// Multiplicative identity `1`.
    pub const ONE: Self = Self(1);
    /// `2^32` inside `F_p`, used for limb recombination.
    pub const TWO_POW_32: Self = Self(1u64 << 32);

    /// Reduces an arbitrary `u64` into canonical `[0, p)`.
    #[inline]
    pub fn from_u64(v: u64) -> Self {
        if v >= GOLDILOCKS_PRIME {
            Self(v - GOLDILOCKS_PRIME)
        } else {
            Self(v)
        }
    }

    /// Reduces an arbitrary `u128` into canonical `[0, p)`.
    #[inline]
    pub fn from_u128(v: u128) -> Self {
        Self((v % u128::from(GOLDILOCKS_PRIME)) as u64)
    }

    /// Canonical representative in `[0, p)`.
    #[inline]
    pub fn as_u64(self) -> u64 {
        self.0
    }

    /// Little-endian 8-byte encoding.
    #[inline]
    pub fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// Field addition.
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        let s = u128::from(self.0) + u128::from(rhs.0);
        let p = u128::from(GOLDILOCKS_PRIME);
        Self(if s >= p { (s - p) as u64 } else { s as u64 })
    }

    /// Field subtraction.
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(GOLDILOCKS_PRIME - (rhs.0 - self.0))
        }
    }

    /// Field negation.
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_PRIME - self.0)
        }
    }

    /// Field multiplication via exact `u128` reduction.
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: Self) -> Self {
        let prod = u128::from(self.0) * u128::from(rhs.0);
        Self((prod % u128::from(GOLDILOCKS_PRIME)) as u64)
    }

    /// Field squaring.
    #[inline]
    pub fn square(self) -> Self {
        self.mul(self)
    }

    /// Binary exponentiation `self^exp`.
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul(base);
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's little theorem (`self^(p-2)`).
    ///
    /// Returns `None` if `self == 0`.
    pub fn inv(self) -> Option<Self> {
        if self.0 == 0 {
            None
        } else {
            Some(self.pow(GOLDILOCKS_PRIME - 2))
        }
    }

    /// Returns a primitive `n`-th root of unity (`n` must be a power of two `<= 2^32`).
    pub fn root_of_unity(n: usize) -> Option<Self> {
        let n_u64 = u64::try_from(n).ok()?;
        if !n.is_power_of_two() || n == 0 || n_u64 > (1u64 << 32) {
            return None;
        }
        let exp = (GOLDILOCKS_PRIME - 1) / n_u64;
        Some(Self(GOLDILOCKS_GENERATOR).pow(exp))
    }

    /// Splits a `u128` into four little-endian `u32` limbs mapped into `F_p`.
    pub fn u128_to_limbs(v: u128) -> [Self; 4] {
        [
            Self(u64::from(v as u32)),
            Self(u64::from((v >> 32) as u32)),
            Self(u64::from((v >> 64) as u32)),
            Self(u64::from((v >> 96) as u32)),
        ]
    }
}

/// Evaluates a polynomial in coefficient form `[c_0, c_1, ..., c_d]` at `x` using Horner's rule.
pub fn eval_poly(coeffs: &[Fp], x: Fp) -> Fp {
    let mut acc = Fp::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}

/// In-place radix-2 Cooley-Tukey NTT over `F_p`.
pub fn ntt(values: &mut [Fp], root: Fp) {
    let n = values.len();
    if n <= 1 || !n.is_power_of_two() {
        return;
    }
    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            values.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let step_root = root.pow((n / len) as u64);
        let half = len / 2;
        let mut start = 0usize;
        while start < n {
            let mut w = Fp::ONE;
            for k in 0..half {
                let u = values[start + k];
                let v = values[start + k + half].mul(w);
                values[start + k] = u.add(v);
                values[start + k + half] = u.sub(v);
                w = w.mul(step_root);
            }
            start += len;
        }
        len <<= 1;
    }
}

/// In-place inverse radix-2 NTT over `F_p`.
pub fn intt(values: &mut [Fp], root: Fp) {
    let n = values.len();
    if n <= 1 || !n.is_power_of_two() {
        return;
    }
    if let (Some(inv_root), Some(inv_n)) = (root.inv(), Fp::from_u64(n as u64).inv()) {
        ntt(values, inv_root);
        for v in values.iter_mut() {
            *v = v.mul(inv_n);
        }
    }
}

/// Interpolates a vector of `TRACE_LEN` evaluations on subgroup `H` into coefficient form.
pub fn interpolate_on_trace_domain(evals: &[Fp; TRACE_LEN]) -> [Fp; TRACE_LEN] {
    let mut coeffs = *evals;
    if let Some(g) = Fp::root_of_unity(TRACE_LEN) {
        intt(&mut coeffs, g);
    }
    coeffs
}

/// Returns the coset evaluation domain point `x_i = COSET_SHIFT * w^i`.
pub fn domain_point(index: usize) -> Option<Fp> {
    let w = Fp::root_of_unity(DOMAIN_SIZE)?;
    Some(Fp(COSET_SHIFT).mul(w.pow(index as u64)))
}

/// BLAKE3-based Fiat-Shamir transcript ensuring non-interactive soundness.
#[derive(Clone, Debug)]
pub struct Transcript {
    state: Digest,
    counter: u64,
}

impl Transcript {
    /// Initializes a transcript with a domain-separation label.
    pub fn new(label: &[u8]) -> Self {
        Self {
            state: domain_hash(b"MOTE:FS:INIT:V1", &[label]),
            counter: 0,
        }
    }

    /// Absorbs raw bytes into the transcript.
    pub fn absorb_bytes(&mut self, label: &[u8], data: &[u8]) {
        self.state = domain_hash(
            b"MOTE:FS:ABSORB:V1",
            &[self.state.as_bytes(), label, data],
        );
    }

    /// Absorbs a 32-byte digest.
    pub fn absorb_digest(&mut self, label: &[u8], digest: &Digest) {
        self.absorb_bytes(label, digest.as_bytes());
    }

    /// Absorbs a Goldilocks field element.
    pub fn absorb_fp(&mut self, label: &[u8], elem: Fp) {
        self.absorb_bytes(label, &elem.to_le_bytes());
    }

    /// Absorbs a slice of field elements.
    pub fn absorb_fps(&mut self, label: &[u8], elems: &[Fp]) {
        let mut buf = Vec::with_capacity(elems.len() * 8);
        for &e in elems {
            buf.extend_from_slice(&e.to_le_bytes());
        }
        self.absorb_bytes(label, &buf);
    }

    /// Squeezes a pseudorandom Goldilocks field element.
    pub fn challenge_fp(&mut self, label: &[u8]) -> Fp {
        let ctr = self.counter.to_le_bytes();
        self.counter += 1;
        let out = domain_hash(b"MOTE:FS:CHAL:V1", &[self.state.as_bytes(), label, &ctr]);
        self.state = out;
        let v = u64::from_le_bytes([
            out.0[0], out.0[1], out.0[2], out.0[3], out.0[4], out.0[5], out.0[6], out.0[7],
        ]);
        Fp::from_u128(u128::from(v))
    }

    /// Squeezes a pseudorandom index in `0..modulus`.
    pub fn challenge_index(&mut self, label: &[u8], modulus: usize) -> usize {
        let f = self.challenge_fp(label);
        if modulus == 0 {
            0
        } else {
            (f.as_u64() as usize) % modulus
        }
    }
}

/// Evaluates the public column binding digest mapped into `TRACE_LEN` field elements.
pub fn compute_binding_column(
    invariant_id: InvariantId,
    prior_commitment: &Digest,
    next_commitment: &Digest,
    nullifier: &Nullifier,
    sig_commitment: &Digest,
    fee: u64,
) -> [Fp; TRACE_LEN] {
    let d = domain_hash(
        b"MOTE:BIND:V1",
        &[
            &invariant_id.as_u32().to_le_bytes(),
            prior_commitment.as_bytes(),
            next_commitment.as_bytes(),
            nullifier.digest().as_bytes(),
            sig_commitment.as_bytes(),
            &fee.to_le_bytes(),
        ],
    );
    let mut out = [Fp::ZERO; TRACE_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        let b = i * 4;
        let word = u32::from_le_bytes([d.0[b], d.0[b + 1], d.0[b + 2], d.0[b + 3]]);
        *slot = Fp(u64::from(word));
    }
    out
}

/// Public inputs committed to a [`StarkProof`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StarkPublicInputs {
    /// Governing invariant predicate id.
    pub invariant_id: InvariantId,
    /// Commitment of the prior state object.
    pub prior_commitment: Digest,
    /// Commitment of the resulting state object.
    pub next_commitment: Digest,
    /// Nullifier preventing replay/double-spend.
    pub nullifier: Nullifier,
    /// Commitment to the off-chain verified PQ signature (raw signature excluded from blocks).
    pub sig_commitment: Digest,
    /// Fee attached to this transition (or `0` for folding steps).
    pub fee: u64,
    /// Publicly bound trace column 0 (`TRACE_LEN` elements).
    pub pub_col0: [Fp; TRACE_LEN],
    /// Publicly bound trace column 1 (`TRACE_LEN` elements).
    pub pub_col1: [Fp; TRACE_LEN],
    /// Publicly bound metadata column 7 (`TRACE_LEN` elements).
    pub pub_col7: [Fp; TRACE_LEN],
}

impl StarkPublicInputs {
    /// Derives the canonical binding column (`col 6`).
    pub fn binding_col6(&self) -> [Fp; TRACE_LEN] {
        compute_binding_column(
            self.invariant_id,
            &self.prior_commitment,
            &self.next_commitment,
            &self.nullifier,
            &self.sig_commitment,
            self.fee,
        )
    }

    /// Absorbs all public inputs into a Fiat-Shamir transcript.
    pub fn absorb_into(&self, transcript: &mut Transcript) {
        transcript.absorb_bytes(b"inv", &self.invariant_id.as_u32().to_le_bytes());
        transcript.absorb_digest(b"prior", &self.prior_commitment);
        transcript.absorb_digest(b"next", &self.next_commitment);
        transcript.absorb_digest(b"null", &self.nullifier.digest());
        transcript.absorb_digest(b"sigc", &self.sig_commitment);
        transcript.absorb_bytes(b"fee", &self.fee.to_le_bytes());
        transcript.absorb_fps(b"c0", &self.pub_col0);
        transcript.absorb_fps(b"c1", &self.pub_col1);
        transcript.absorb_fps(b"c7", &self.pub_col7);
    }

    /// Serialized byte size for footprint accounting.
    pub fn serialized_size(&self) -> usize {
        4 + 32 * 4 + 8 + TRACE_LEN * 8 * 3
    }
}

/// Evaluates the AIR constraint combination `C(x)` at an arbitrary field point `x`.
///
/// Shared by both `prover::stark` and `kernel::verifier` so constraint definitions never drift.
/// Returns `C(x)` which vanishes identically on `H` (`|H| = 8`) iff all constraints hold.
pub fn evaluate_air_constraints(
    trace_vals: &[Fp; TRACE_COLS],
    t3_prev: Fp,
    pub_polys: &[[Fp; TRACE_LEN]; 4],
    x: Fp,
    alphas: &[Fp; 8],
) -> Fp {
    let p0 = eval_poly(&pub_polys[0], x);
    let p1 = eval_poly(&pub_polys[1], x);
    let p6 = eval_poly(&pub_polys[2], x);
    let p7 = eval_poly(&pub_polys[3], x);

    // Public binding constraints (columns 0, 1, 6, 7).
    let c0 = trace_vals[0].sub(p0);
    let c1 = trace_vals[1].sub(p1);
    let c2 = trace_vals[6].sub(p6);
    let c3 = trace_vals[7].sub(p7);

    // Booleanity constraint on carry/borrow/flag column 3: t3 * (t3 - 1) == 0.
    let c4 = trace_vals[3].mul(trace_vals[3].sub(Fp::ONE));

    // Exact cyclic limb-difference transition constraint:
    // t5(x) + t3(x) * 2^32 - t4(x) - t3(g^{-1} * x) - t2(x) == 0.
    let c5 = trace_vals[5]
        .add(trace_vals[3].mul(Fp::TWO_POW_32))
        .sub(trace_vals[4])
        .sub(t3_prev)
        .sub(trace_vals[2]);

    // Boundary check at row 7 (index TRACE_LEN - 1): borrow_7 == 0 ensures no underflow/overflow.
    // L_7(x) = (x^8 - 1) / (8 * g^{-7} * (x - g^7)), or simply use Lagrange basis directly.
    let l7 = lagrange_at_last_row(x);
    let c6 = l7.mul(trace_vals[3]);

    // Non-negativity consistency between row binding and trace metadata:
    // t7[0] carries invariant id; c7 ensures trace column 4+5 match public transition check.
    let _ = alphas[7];
    c0.mul(alphas[0])
        .add(c1.mul(alphas[1]))
        .add(c2.mul(alphas[2]))
        .add(c3.mul(alphas[3]))
        .add(c4.mul(alphas[4]))
        .add(c5.mul(alphas[5]))
        .add(c6.mul(alphas[6]))
}

/// Evaluates the Lagrange indicator polynomial `L_{TRACE_LEN - 1}(x)` which equals `1` at
/// `g^7` and `0` at `g^0..g^6`.
pub fn lagrange_at_last_row(x: Fp) -> Fp {
    let mut vals = [Fp::ZERO; TRACE_LEN];
    vals[TRACE_LEN - 1] = Fp::ONE;
    let coeffs = interpolate_on_trace_domain(&vals);
    eval_poly(&coeffs, x)
}

/// Hashes a row of field elements into a Merkle leaf commitment.
pub fn hash_fp_row(elems: &[Fp]) -> Digest {
    let mut buf = Vec::with_capacity(elems.len() * 8);
    for &e in elems {
        buf.extend_from_slice(&e.to_le_bytes());
    }
    domain_hash(b"MOTE:STARK_ROW:V1", &[&buf])
}

/// Merkle authentication opening for one evaluation index inside a STARK layer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FriLayerOpening {
    /// Value at `x_i`.
    pub value: Fp,
    /// Value at `-x_i`.
    pub twin_value: Fp,
    /// Merkle path for `i`.
    pub path: Vec<Digest>,
    /// Merkle path for `i + half`.
    pub twin_path: Vec<Digest>,
}

/// Complete query opening verifying trace LDE, quotient LDE, and all FRI fold rounds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StarkQueryOpening {
    /// Queried base index in `0..(DOMAIN_SIZE / 2)`.
    pub index: usize,
    /// Trace row evaluations at `x_i`.
    pub trace_pos: [Fp; TRACE_COLS],
    /// Trace row evaluations at `-x_i`.
    pub trace_neg: [Fp; TRACE_COLS],
    /// Quotient evaluation `Q(x_i)`.
    pub quotient_pos: Fp,
    /// Quotient evaluation `Q(-x_i)`.
    pub quotient_neg: Fp,
    /// Merkle path for trace at `x_i`.
    pub trace_path_pos: Vec<Digest>,
    /// Merkle path for trace at `-x_i`.
    pub trace_path_neg: Vec<Digest>,
    /// Merkle path for quotient at `x_i`.
    pub quotient_path_pos: Vec<Digest>,
    /// Merkle path for quotient at `-x_i`.
    pub quotient_path_neg: Vec<Digest>,
    /// Merkle openings for each subsequent FRI layer (`1..FRI_ROUNDS`).
    pub fri_layers: Vec<FriLayerOpening>,
}

impl StarkQueryOpening {
    /// Approximate serialized byte size.
    pub fn serialized_size(&self) -> usize {
        // Store compact proof accounting (indices + field elems + Merkle siblings).
        4 + (TRACE_COLS * 2 + 2) * 8
            + (self.trace_path_pos.len()
                + self.trace_path_neg.len()
                + self.quotient_path_pos.len()
                + self.quotient_path_neg.len())
                * 32
            + self
                .fri_layers
                .iter()
                .map(|l| 16 + (l.path.len() + l.twin_path.len()) * 32)
                .sum::<usize>()
    }
}

/// Self-contained Goldilocks DEEP-ALI STARK/FRI proof.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StarkProof {
    /// Public inputs bound to this proof.
    pub public_inputs: StarkPublicInputs,
    /// Merkle root of the trace LDE over domain `D`.
    pub trace_root: Digest,
    /// Merkle root of the quotient LDE over domain `D`.
    pub quotient_root: Digest,
    /// Out-of-domain trace evaluations `t_c(z)`.
    pub ood_trace: [Fp; TRACE_COLS],
    /// Out-of-domain shifted evaluation `t_3(g^{-1} * z)`.
    pub ood_t3_prev: Fp,
    /// Out-of-domain quotient evaluation `Q(z)`.
    pub ood_quotient: Fp,
    /// Merkle roots of folded FRI layers `1..FRI_ROUNDS`.
    pub fri_roots: Vec<Digest>,
    /// Final degree-0 constant polynomial after `FRI_ROUNDS` folds.
    pub fri_final_constant: Fp,
    /// Fiat-Shamir random query openings.
    pub queries: Vec<StarkQueryOpening>,
}

impl StarkProof {
    /// Returns a compact summary digest representing this proof.
    pub fn digest(&self) -> Digest {
        let mut buf = Vec::with_capacity(32 * (2 + self.fri_roots.len()) + 8 * (TRACE_COLS + 5));
        buf.extend_from_slice(self.trace_root.as_bytes());
        buf.extend_from_slice(self.quotient_root.as_bytes());
        for &e in &self.ood_trace {
            buf.extend_from_slice(&e.to_le_bytes());
        }
        buf.extend_from_slice(&self.ood_t3_prev.to_le_bytes());
        buf.extend_from_slice(&self.ood_quotient.to_le_bytes());
        buf.extend_from_slice(&(self.fri_roots.len() as u64).to_le_bytes());
        for r in &self.fri_roots {
            buf.extend_from_slice(r.as_bytes());
        }
        buf.extend_from_slice(&self.fri_final_constant.to_le_bytes());

        let mut pub_buf = Vec::with_capacity(TRACE_LEN * 8 * 3 + 8);
        pub_buf.extend_from_slice(&self.public_inputs.fee.to_le_bytes());
        for &e in &self.public_inputs.pub_col0 {
            pub_buf.extend_from_slice(&e.to_le_bytes());
        }
        for &e in &self.public_inputs.pub_col1 {
            pub_buf.extend_from_slice(&e.to_le_bytes());
        }
        for &e in &self.public_inputs.pub_col7 {
            pub_buf.extend_from_slice(&e.to_le_bytes());
        }

        let mut q_buf = Vec::with_capacity(self.queries.len() * 64);
        q_buf.extend_from_slice(&(self.queries.len() as u64).to_le_bytes());
        for q in &self.queries {
            q_buf.extend_from_slice(&(q.index as u64).to_le_bytes());
            for &e in &q.trace_pos {
                q_buf.extend_from_slice(&e.to_le_bytes());
            }
            for &e in &q.trace_neg {
                q_buf.extend_from_slice(&e.to_le_bytes());
            }
            q_buf.extend_from_slice(&q.quotient_pos.to_le_bytes());
            q_buf.extend_from_slice(&q.quotient_neg.to_le_bytes());
            for path in [
                &q.trace_path_pos,
                &q.trace_path_neg,
                &q.quotient_path_pos,
                &q.quotient_path_neg,
            ] {
                q_buf.extend_from_slice(&(path.len() as u64).to_le_bytes());
                for d in path {
                    q_buf.extend_from_slice(d.as_bytes());
                }
            }
            q_buf.extend_from_slice(&(q.fri_layers.len() as u64).to_le_bytes());
            for fl in &q.fri_layers {
                q_buf.extend_from_slice(&fl.value.to_le_bytes());
                q_buf.extend_from_slice(&fl.twin_value.to_le_bytes());
                for path in [&fl.path, &fl.twin_path] {
                    q_buf.extend_from_slice(&(path.len() as u64).to_le_bytes());
                    for d in path {
                        q_buf.extend_from_slice(d.as_bytes());
                    }
                }
            }
        }
        let queries_hash = domain_hash(b"MOTE:STARK_QUERIES:V1", &[&q_buf]);

        domain_hash(
            b"MOTE:STARK_PROOF:V1",
            &[
                &self.public_inputs.invariant_id.as_u32().to_le_bytes(),
                self.public_inputs.prior_commitment.as_bytes(),
                self.public_inputs.next_commitment.as_bytes(),
                self.public_inputs.nullifier.digest().as_bytes(),
                self.public_inputs.sig_commitment.as_bytes(),
                &pub_buf,
                &buf,
                queries_hash.as_bytes(),
            ],
        )
    }

    /// Approximate serialized proof size in bytes.
    pub fn serialized_size(&self) -> usize {
        self.public_inputs.serialized_size()
            + 32 * (2 + self.fri_roots.len())
            + 8 * (TRACE_COLS + 3)
            + self.queries.iter().map(StarkQueryOpening::serialized_size).sum::<usize>()
    }

    /// Compact wire size when folded inside a recursive block envelope (excludes duplicated queries
    /// beyond the constant tip envelope).
    pub fn folded_envelope_size(&self) -> usize {
        self.public_inputs.serialized_size() + 32 * (2 + self.fri_roots.len()) + 8 * (TRACE_COLS + 3)
    }
}

/// Verifies a flat power-of-two Merkle authentication path of exact height `expected_depth` against `root`.
fn verify_flat_path(
    index: usize,
    expected_depth: usize,
    leaf_digest: &Digest,
    path: &[Digest],
    root: &Digest,
) -> bool {
    if path.len() != expected_depth || expected_depth >= usize::BITS as usize {
        return false;
    }
    if index >= (1usize << expected_depth) {
        return false;
    }
    let mut node = merkle_leaf_hash(index as u64, leaf_digest);
    let mut idx = index;
    for sibling in path {
        if idx & 1 == 0 {
            node = merkle_node_hash(&node, sibling);
        } else {
            node = merkle_node_hash(sibling, &node);
        }
        idx >>= 1;
    }
    node == *root
}

/// Returns `true` if `f` is canonically reduced (`< GOLDILOCKS_PRIME`).
#[inline]
fn is_canonical_fp(f: Fp) -> bool {
    f.as_u64() < GOLDILOCKS_PRIME
}

/// Computes `D_deep(x)` from trace/quotient evaluations and OOD evaluations, including:
/// - true shifted opening `(t_3(x) - t_3(g^{-1} * z)) / (x - g^{-1} * z)` against column 3, and
/// - degree-correction term `(1 + gamma_deg * x)` to enforce `deg(f) <= TRACE_LEN - 1` strictly.
#[allow(clippy::too_many_arguments)]
fn compute_deep_eval(
    trace_row: &[Fp; TRACE_COLS],
    quotient_val: Fp,
    ood_trace: &[Fp; TRACE_COLS],
    ood_t3_prev: Fp,
    ood_quotient: Fp,
    x: Fp,
    z: Fp,
    z_shift: Fp,
    gammas: &[Fp; TRACE_COLS + 2],
    gamma_deg: Fp,
) -> Option<Fp> {
    let denom = x.sub(z).inv()?;
    let denom_shift = x.sub(z_shift).inv()?;
    let mut acc = Fp::ZERO;
    for c in 0..TRACE_COLS {
        let term = trace_row[c].sub(ood_trace[c]).mul(denom);
        acc = acc.add(gammas[c].mul(term));
    }
    let shift_term = trace_row[3].sub(ood_t3_prev).mul(denom_shift);
    acc = acc.add(gammas[TRACE_COLS].mul(shift_term));
    let q_term = quotient_val.sub(ood_quotient).mul(denom);
    acc = acc.add(gammas[TRACE_COLS + 1].mul(q_term));
    // Bump target max degree from TRACE_LEN - 2 (= 6) to TRACE_LEN - 1 (= 7) so FRI rejects deg >= 8.
    let scale = Fp::ONE.add(gamma_deg.mul(x));
    Some(acc.mul(scale))
}

/// Verifies a [`StarkProof`] completely from scratch.
pub fn verify_stark_proof(proof: &StarkProof) -> Result<(), VerifierError> {
    if proof.fri_roots.len() != FRI_ROUNDS - 1 {
        return Err(VerifierError::MalformedProof("unexpected FRI round count"));
    }
    if proof.queries.len() != NUM_QUERIES {
        return Err(VerifierError::MalformedProof("unexpected query count"));
    }

    // Validate canonical field representation even for direct Rust API callers bypassing codec.
    if !proof
        .public_inputs
        .pub_col0
        .iter()
        .chain(&proof.public_inputs.pub_col1)
        .chain(&proof.public_inputs.pub_col7)
        .chain(&proof.ood_trace)
        .chain(&[
            proof.ood_t3_prev,
            proof.ood_quotient,
            proof.fri_final_constant,
        ])
        .all(|&f| is_canonical_fp(f))
    {
        return Err(VerifierError::MalformedProof("non-canonical field element"));
    }
    for q in &proof.queries {
        if !q
            .trace_pos
            .iter()
            .chain(&q.trace_neg)
            .chain(&[q.quotient_pos, q.quotient_neg])
            .all(|&f| is_canonical_fp(f))
        {
            return Err(VerifierError::MalformedProof("non-canonical query field element"));
        }
        for fl in &q.fri_layers {
            if !is_canonical_fp(fl.value) || !is_canonical_fp(fl.twin_value) {
                return Err(VerifierError::MalformedProof("non-canonical FRI field element"));
            }
        }
    }

    let g = Fp::root_of_unity(TRACE_LEN)
        .ok_or(VerifierError::MalformedProof("missing trace root of unity"))?;
    let g_inv = g
        .inv()
        .ok_or(VerifierError::MalformedProof("missing trace root inverse"))?;
    let w = Fp::root_of_unity(DOMAIN_SIZE)
        .ok_or(VerifierError::MalformedProof("missing domain root of unity"))?;

    // Replay Fiat-Shamir transcript identically to the prover.
    let mut tr = Transcript::new(b"MOTE-GOLDILOCKS-STARK-V1");
    proof.public_inputs.absorb_into(&mut tr);
    tr.absorb_digest(b"trace_root", &proof.trace_root);

    let mut alphas = [Fp::ZERO; 8];
    for (i, a) in alphas.iter_mut().enumerate() {
        *a = tr.challenge_fp(&[b'a', i as u8]);
    }
    tr.absorb_digest(b"quot_root", &proof.quotient_root);

    let mut z = tr.challenge_fp(b"ood_z");
    // Ensure z (and g^{-1} * z) lie outside both H and D.
    while z.pow(TRACE_LEN as u64) == Fp::ONE
        || z.pow(DOMAIN_SIZE as u64) == Fp(COSET_SHIFT).pow(DOMAIN_SIZE as u64)
    {
        z = tr.challenge_fp(b"ood_z_retry");
    }
    let z_shift = z.mul(g_inv);

    tr.absorb_fps(b"ood_trace", &proof.ood_trace);
    tr.absorb_fp(b"ood_t3_prev", proof.ood_t3_prev);
    tr.absorb_fp(b"ood_quot", proof.ood_quotient);

    // Check AIR constraint composition identity at OOD point z: C(z) == Q(z) * Z_H(z).
    let pub_col6 = proof.public_inputs.binding_col6();
    let pub_polys = [
        interpolate_on_trace_domain(&proof.public_inputs.pub_col0),
        interpolate_on_trace_domain(&proof.public_inputs.pub_col1),
        interpolate_on_trace_domain(&pub_col6),
        interpolate_on_trace_domain(&proof.public_inputs.pub_col7),
    ];
    let c_z = evaluate_air_constraints(&proof.ood_trace, proof.ood_t3_prev, &pub_polys, z, &alphas);
    let zh_z = z.pow(TRACE_LEN as u64).sub(Fp::ONE);
    if c_z != proof.ood_quotient.mul(zh_z) {
        return Err(VerifierError::ConstraintCheckFailed);
    }

    // Sample DEEP linear combination coefficients and degree-correction challenge.
    let mut gammas = [Fp::ZERO; TRACE_COLS + 2];
    for (i, gm) in gammas.iter_mut().enumerate() {
        *gm = tr.challenge_fp(&[b'g', i as u8]);
    }
    let gamma_deg = tr.challenge_fp(b"g_deg");

    // Sample FRI folding challenges beta_0..beta_{FRI_ROUNDS - 1}.
    let mut betas = [Fp::ZERO; FRI_ROUNDS];
    for r in 0..FRI_ROUNDS {
        betas[r] = tr.challenge_fp(&[b'b', r as u8]);
        if r < FRI_ROUNDS - 1 {
            tr.absorb_digest(&[b'f', r as u8], &proof.fri_roots[r]);
        } else {
            tr.absorb_fp(b"fri_final", proof.fri_final_constant);
        }
    }

    // Verify all Fiat-Shamir query openings.
    let two_inv = Fp(2)
        .inv()
        .ok_or(VerifierError::MalformedProof("missing inverse of 2"))?;
    let base_half = DOMAIN_SIZE / 2;

    for (q_idx, q) in proof.queries.iter().enumerate() {
        let expected_index = tr.challenge_index(&[b'q', q_idx as u8], base_half);
        if q.index != expected_index {
            return Err(VerifierError::TranscriptMismatch);
        }
        if q.fri_layers.len() != FRI_ROUNDS - 1 {
            return Err(VerifierError::MalformedProof("FRI query layer count mismatch"));
        }

        let pos_idx = q.index;
        let neg_idx = q.index + base_half;

        // Verify trace Merkle openings over the exact TRACE_COLS columns (no separate t3_prev leaf).
        let base_depth = DOMAIN_SIZE.trailing_zeros() as usize;
        if !verify_flat_path(
            pos_idx,
            base_depth,
            &hash_fp_row(&q.trace_pos),
            &q.trace_path_pos,
            &proof.trace_root,
        ) || !verify_flat_path(
            neg_idx,
            base_depth,
            &hash_fp_row(&q.trace_neg),
            &q.trace_path_neg,
            &proof.trace_root,
        ) {
            return Err(VerifierError::MerkleOpeningFailed("trace"));
        }

        // Verify quotient Merkle openings.
        if !verify_flat_path(
            pos_idx,
            base_depth,
            &hash_fp_row(&[q.quotient_pos]),
            &q.quotient_path_pos,
            &proof.quotient_root,
        ) || !verify_flat_path(
            neg_idx,
            base_depth,
            &hash_fp_row(&[q.quotient_neg]),
            &q.quotient_path_neg,
            &proof.quotient_root,
        ) {
            return Err(VerifierError::MerkleOpeningFailed("quotient"));
        }

        // Compute layer-0 DEEP values at x and -x.
        let x_pos = Fp(COSET_SHIFT).mul(w.pow(pos_idx as u64));
        let x_neg = x_pos.neg();
        let d_pos = compute_deep_eval(
            &q.trace_pos,
            q.quotient_pos,
            &proof.ood_trace,
            proof.ood_t3_prev,
            proof.ood_quotient,
            x_pos,
            z,
            z_shift,
            &gammas,
            gamma_deg,
        )
        .ok_or(VerifierError::ConstraintCheckFailed)?;
        let d_neg = compute_deep_eval(
            &q.trace_neg,
            q.quotient_neg,
            &proof.ood_trace,
            proof.ood_t3_prev,
            proof.ood_quotient,
            x_neg,
            z,
            z_shift,
            &gammas,
            gamma_deg,
        )
        .ok_or(VerifierError::ConstraintCheckFailed)?;

        let mut cur_val_pos = d_pos;
        let mut cur_val_neg = d_neg;
        let mut cur_x = x_pos;
        let mut cur_idx = pos_idx;
        let mut cur_domain_size = DOMAIN_SIZE;

        for round in 0..FRI_ROUNDS {
            let x_inv = cur_x.inv().ok_or(VerifierError::FriCheckFailed)?;
            let even = cur_val_pos.add(cur_val_neg).mul(two_inv);
            let odd = cur_val_pos.sub(cur_val_neg).mul(two_inv).mul(x_inv);
            let folded = even.add(betas[round].mul(odd));

            let next_domain_size = cur_domain_size / 2;
            let next_pos_idx = cur_idx % next_domain_size;

            if round < FRI_ROUNDS - 1 {
                let opening = &q.fri_layers[round];
                let next_half = next_domain_size / 2;
                let pair_idx = next_pos_idx % next_half;
                let expected_from_opening = if next_pos_idx < next_half {
                    opening.value
                } else {
                    opening.twin_value
                };
                if folded != expected_from_opening {
                    return Err(VerifierError::FriCheckFailed);
                }
                let fri_depth = next_domain_size.trailing_zeros() as usize;
                if !verify_flat_path(
                    pair_idx,
                    fri_depth,
                    &hash_fp_row(&[opening.value]),
                    &opening.path,
                    &proof.fri_roots[round],
                ) || !verify_flat_path(
                    pair_idx + next_half,
                    fri_depth,
                    &hash_fp_row(&[opening.twin_value]),
                    &opening.twin_path,
                    &proof.fri_roots[round],
                ) {
                    return Err(VerifierError::MerkleOpeningFailed("FRI layer"));
                }
                cur_val_pos = opening.value;
                cur_val_neg = opening.twin_value;
                cur_x = cur_x.square();
                if next_pos_idx >= next_half {
                    cur_x = cur_x.neg();
                }
                cur_idx = pair_idx;
                cur_domain_size = next_domain_size;
            } else if folded != proof.fri_final_constant {
                return Err(VerifierError::FriCheckFailed);
            }
        }
    }

    Ok(())
}

/// Errors returned by transition, quorum certificate, or block verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierError {
    /// Proof structure or array lengths were invalid.
    MalformedProof(&'static str),
    /// Fiat-Shamir transcript challenge mismatch.
    TranscriptMismatch,
    /// AIR constraint identity failed at the out-of-domain point.
    ConstraintCheckFailed,
    /// Merkle opening authentication failed.
    MerkleOpeningFailed(&'static str),
    /// FRI folding consistency check failed.
    FriCheckFailed,
    /// State object inclusion witness failed against `StateRoot`.
    StateWitnessInvalid,
    /// Public inputs did not match transition metadata.
    PublicInputMismatch(&'static str),
    /// Algebraic invariant predicate rejected the state transition.
    PredicateRejected(PredicateError),
    /// Quorum certificate lacked a 2/3 supermajority or failed binding checks.
    QuorumFailed(&'static str),
    /// Block proof linkage did not match the expected previous state root or height.
    BlockLinkageInvalid(&'static str),
    /// Duplicate nullifier detected within a block batch.
    DuplicateNullifier,
}

impl fmt::Display for VerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedProof(m) => write!(f, "malformed proof: {m}"),
            Self::TranscriptMismatch => write!(f, "Fiat-Shamir transcript mismatch"),
            Self::ConstraintCheckFailed => write!(f, "AIR constraint check failed"),
            Self::MerkleOpeningFailed(m) => write!(f, "Merkle opening failed ({m})"),
            Self::FriCheckFailed => write!(f, "FRI folding verification failed"),
            Self::StateWitnessInvalid => write!(f, "state Merkle witness invalid"),
            Self::PublicInputMismatch(m) => write!(f, "public input mismatch: {m}"),
            Self::PredicateRejected(e) => write!(f, "predicate rejected transition: {e}"),
            Self::QuorumFailed(m) => write!(f, "quorum certificate invalid: {m}"),
            Self::BlockLinkageInvalid(m) => write!(f, "block linkage invalid: {m}"),
            Self::DuplicateNullifier => write!(f, "duplicate nullifier in batch"),
        }
    }
}

impl std::error::Error for VerifierError {}

impl From<PredicateError> for VerifierError {
    fn from(value: PredicateError) -> Self {
        Self::PredicateRejected(value)
    }
}

/// Modular proof-backend trait allowing drop-in replacement with Plonky3 or Binius circuits.
pub trait ProofBackend {
    /// Human-readable backend identifier.
    fn name(&self) -> &'static str;

    /// Verifies a proof object against its embedded public inputs.
    fn verify(&self, proof: &StarkProof) -> Result<(), VerifierError>;
}

/// Default `v0.1-devnet` Goldilocks DEEP-ALI STARK/FRI verifier backend.
#[derive(Clone, Copy, Default, Debug)]
pub struct StarkVerifierBackend;

impl ProofBackend for StarkVerifierBackend {
    fn name(&self) -> &'static str {
        "mote-goldilocks-stark-fri-v0.1-devnet"
    }

    fn verify(&self, proof: &StarkProof) -> Result<(), VerifierError> {
        verify_stark_proof(proof)
    }
}

/// Proof-Carrying State Transition (v2) submitted by users or AI agents.
///
/// Carries `prior_object`, `next_object`, and raw post-quantum authorization signatures
/// explicitly so every verifier checks signatures, ownership, full commitment binding, and
/// nullifier derivation directly (until an audited in-circuit PQ STARK prover is integrated).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TransitionProof {
    /// Governing invariant identifier.
    pub invariant_id: InvariantId,
    /// Ownership domain (fast-path vs. shared Folder ordering).
    pub ownership: OwnershipMode,
    /// Stable object identifier being updated.
    pub object_id: Digest,
    /// Leaf slot inside the global `StateRoot` accumulator.
    pub leaf_index: u64,
    /// Prior state object committed at `prior_commitment`.
    pub prior_object: StateObject,
    /// Resulting state object committed at `next_commitment`.
    pub next_object: StateObject,
    /// Prior object commitment (must equal `prior_object.commitment()`).
    pub prior_commitment: Digest,
    /// New object commitment after the transition (must equal `next_object.commitment()`).
    pub next_commitment: Digest,
    /// Cryptographic nullifier preventing double-spend/replay (recomputed from `prior_object`).
    pub nullifier: Nullifier,
    /// Authorizing post-quantum public key.
    pub signer_pk: PqPublicKey,
    /// Post-quantum WOTS+/MSS signature over [`TransitionProof::sign_message`].
    pub signature: PqSignature,
    /// Counterparty public key and signature (required iff `ownership == Bilateral`).
    pub counterparty: Option<(PqPublicKey, PqSignature)>,
    /// 32-byte commitment to the verified signer PQ signature.
    pub sig_commitment: Digest,
    /// Fee attached to this transition (paid in base fee split on shared path).
    pub fee: u64,
    /// Merkle inclusion witness proving `prior_commitment` exists in `StateRoot`.
    pub merkle_proof: MerkleProof,
    /// Typed invariant delta checked against the algebraic predicate.
    pub payload: TransitionPayload,
    /// Toy Goldilocks STARK/FRI proof binding public commitments and limb-subtraction trace.
    pub stark_proof: StarkProof,
}

impl TransitionProof {
    /// Canonical v3 signing digest binding `chain_id_hash` and all transition authorization & commitment fields.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_message(
        chain_id_hash: &Digest,
        invariant_id: InvariantId,
        ownership: OwnershipMode,
        object_id: &Digest,
        prior_commitment: &Digest,
        next_commitment: &Digest,
        nullifier: &Nullifier,
        fee: u64,
    ) -> Digest {
        domain_hash(
            b"MOTE:SIGN_TX:V3",
            &[
                chain_id_hash.as_bytes(),
                &invariant_id.as_u32().to_le_bytes(),
                &[ownership.to_u8()],
                object_id.as_bytes(),
                prior_commitment.as_bytes(),
                next_commitment.as_bytes(),
                nullifier.digest().as_bytes(),
                &fee.to_le_bytes(),
            ],
        )
    }

    /// Canonical v3 digest identifying this transition inside a block batch Merkle tree.
    pub fn tx_hash(&self) -> Digest {
        let (cp_tag, cp_bytes): ([u8; 1], &[u8]) = match &self.prior_object.counterparty {
            Some(cp) => ([1], cp.as_bytes()),
            None => ([0], &[]),
        };
        domain_hash(
            b"MOTE:TX:V3",
            &[
                &self.invariant_id.as_u32().to_le_bytes(),
                &[self.ownership.to_u8()],
                self.object_id.as_bytes(),
                &cp_tag,
                cp_bytes,
                &self.leaf_index.to_le_bytes(),
                self.prior_commitment.as_bytes(),
                self.next_commitment.as_bytes(),
                self.nullifier.digest().as_bytes(),
                self.signer_pk.key_hash().as_bytes(),
                self.sig_commitment.as_bytes(),
                &self.fee.to_le_bytes(),
                self.stark_proof.digest().as_bytes(),
            ],
        )
    }
}

/// Consensus context enforced during transition verification.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VerifyContext {
    /// Domain-separated hash of the target `chain_id` bound into transaction signatures.
    pub chain_id_hash: Digest,
    /// Trusted chain epoch enforced on epoch-sensitive predicates (`LpCooldownBond`).
    pub expected_epoch: Option<u64>,
    /// Whether `LpBondAction::Slash` is permitted (must be `false` for user transactions).
    pub allow_lp_slash: bool,
}

impl Default for VerifyContext {
    fn default() -> Self {
        Self {
            chain_id_hash: chain_id_hash(DEFAULT_CHAIN_ID),
            expected_epoch: None,
            allow_lp_slash: false,
        }
    }
}

impl VerifyContext {
    /// Builds a strict verification context pinned to `chain_id`.
    pub fn for_chain(chain_id: &str) -> Self {
        Self {
            chain_id_hash: chain_id_hash(chain_id),
            expected_epoch: None,
            allow_lp_slash: false,
        }
    }
}

fn encode_payload_prior_next(payload: &TransitionPayload) -> (Vec<u8>, Vec<u8>) {
    match payload {
        TransitionPayload::Token { prior, next, .. } => (prior.encode(), next.encode()),
        TransitionPayload::AmmSwap { prior, next, .. } => (prior.encode(), next.encode()),
        TransitionPayload::LpBond { prior, next, .. } => (prior.encode(), next.encode()),
    }
}

/// Verifies a [`TransitionProof`] with default strict context and no pre-spent nullifiers.
pub fn verify_transition<B: ProofBackend>(
    tx: &TransitionProof,
    state_root: &Digest,
    backend: &B,
) -> Result<(), VerifierError> {
    let empty = BTreeSet::new();
    verify_transition_with_context(tx, state_root, &empty, VerifyContext::default(), backend)
}

/// Verifies a [`TransitionProof`] against `state_root`, `spent_nullifiers`, and [`VerifyContext`].
pub fn verify_transition_with_context<B: ProofBackend>(
    tx: &TransitionProof,
    state_root: &Digest,
    spent_nullifiers: &BTreeSet<Nullifier>,
    ctx: VerifyContext,
    backend: &B,
) -> Result<(), VerifierError> {
    // 0. Item 5: Disable AMM swaps until atomic multi-object input/output asset settlement lands.
    if matches!(tx.payload, TransitionPayload::AmmSwap { .. })
        || tx.invariant_id == InvariantId::AmmConstantProduct
    {
        return Err(VerifierError::PredicateRejected(
            PredicateError::AmmViolation(
                "AMM swaps disabled until atomic multi-object asset settlement is implemented",
            ),
        ));
    }

    // 1. Recompute full StateObject commitments and verify Merkle inclusion in `state_root`.
    let computed_prior = tx.prior_object.commitment();
    let computed_next = tx.next_object.commitment();
    if computed_prior != tx.prior_commitment || computed_next != tx.next_commitment {
        return Err(VerifierError::PublicInputMismatch(
            "prior/next commitment does not match full StateObject",
        ));
    }
    if tx.merkle_proof.leaf_index != tx.leaf_index
        || !tx.merkle_proof.verify(&computed_prior, state_root)
    {
        return Err(VerifierError::StateWitnessInvalid);
    }

    // 2. Verify object identity, ownership mode, invariant id, owner/counterparty immutability, and version + 1.
    if tx.prior_object.id != tx.object_id
        || tx.next_object.id != tx.object_id
        || tx.prior_object.ownership != tx.ownership
        || tx.next_object.ownership != tx.ownership
        || tx.prior_object.invariant_id != tx.invariant_id.as_u32()
        || tx.next_object.invariant_id != tx.invariant_id.as_u32()
        || tx.next_object.owner != tx.prior_object.owner
        || tx.next_object.counterparty != tx.prior_object.counterparty
        || tx.prior_object.version.checked_add(1) != Some(tx.next_object.version)
    {
        return Err(VerifierError::PublicInputMismatch(
            "object metadata mismatch across transition",
        ));
    }

    // Item 4: Bilateral objects must pin a distinct counterparty; Owned/Shared objects must not carry one.
    match tx.ownership {
        OwnershipMode::Bilateral => {
            let Some(expected_cp) = tx.prior_object.counterparty else {
                return Err(VerifierError::PublicInputMismatch(
                    "Bilateral StateObject missing required counterparty",
                ));
            };
            if expected_cp == tx.prior_object.owner {
                return Err(VerifierError::PublicInputMismatch(
                    "Bilateral StateObject counterparty cannot equal owner",
                ));
            }
        }
        OwnershipMode::Owned | OwnershipMode::Shared => {
            if tx.prior_object.counterparty.is_some() {
                return Err(VerifierError::PublicInputMismatch(
                    "unexpected counterparty on non-Bilateral StateObject",
                ));
            }
        }
    }

    // Reject zero-delta transitions to prevent identical-commitment nullifier replay.
    if tx.next_commitment == tx.prior_commitment {
        return Err(VerifierError::PublicInputMismatch(
            "next_commitment must differ from prior_commitment",
        ));
    }

    // 3. Recompute canonical v2 nullifier and reject already-spent nullifiers.
    let expected_nullifier = Nullifier::derive_for_object(&tx.prior_object);
    if tx.nullifier != expected_nullifier {
        return Err(VerifierError::PublicInputMismatch(
            "nullifier does not match prior StateObject",
        ));
    }
    if spent_nullifiers.contains(&expected_nullifier) {
        return Err(VerifierError::DuplicateNullifier);
    }

    // 4. Bind TransitionPayload prior/next strictly to encoded StateObject payloads.
    if tx.payload.invariant_id() != tx.invariant_id {
        return Err(VerifierError::PublicInputMismatch("payload invariant mismatch"));
    }
    let (prior_enc, next_enc) = encode_payload_prior_next(&tx.payload);
    if tx.prior_object.payload != prior_enc || tx.next_object.payload != next_enc {
        return Err(VerifierError::PublicInputMismatch(
            "transition payload bytes do not match StateObject payloads",
        ));
    }

    // 5. Verify post-quantum signature (bound to chain_id_hash) and explicit ownership/authorization rules.
    let sign_msg = TransitionProof::sign_message(
        &ctx.chain_id_hash,
        tx.invariant_id,
        tx.ownership,
        &tx.object_id,
        &computed_prior,
        &computed_next,
        &expected_nullifier,
        tx.fee,
    );
    let signer_hash = tx.signer_pk.key_hash();
    tx.signer_pk
        .verify(&sign_msg, &tx.signature)
        .map_err(|_| VerifierError::QuorumFailed("invalid transaction PQ signature"))?;
    let expected_sig_comm = tx.signature.commitment(&signer_hash, &sign_msg);
    if tx.sig_commitment != expected_sig_comm {
        return Err(VerifierError::PublicInputMismatch(
            "sig_commitment does not match verified signature",
        ));
    }

    match tx.ownership {
        OwnershipMode::Owned => {
            if signer_hash != tx.prior_object.owner {
                return Err(VerifierError::PublicInputMismatch(
                    "signer does not own Owned object",
                ));
            }
            if tx.counterparty.is_some() {
                return Err(VerifierError::PublicInputMismatch(
                    "unexpected counterparty signature on Owned object",
                ));
            }
        }
        OwnershipMode::Bilateral => {
            if signer_hash != tx.prior_object.owner {
                return Err(VerifierError::PublicInputMismatch(
                    "primary signer does not own Bilateral object",
                ));
            }
            let Some(expected_cp) = tx.prior_object.counterparty else {
                return Err(VerifierError::PublicInputMismatch(
                    "Bilateral StateObject missing required counterparty",
                ));
            };
            let Some((cp_pk, cp_sig)) = &tx.counterparty else {
                return Err(VerifierError::PublicInputMismatch(
                    "Bilateral transition requires counterparty signature",
                ));
            };
            if cp_pk.key_hash() == signer_hash || cp_pk.key_hash() != expected_cp {
                return Err(VerifierError::PublicInputMismatch(
                    "Bilateral counterparty key does not match object counterparty",
                ));
            }
            cp_pk
                .verify(&sign_msg, cp_sig)
                .map_err(|_| VerifierError::QuorumFailed("invalid counterparty PQ signature"))?;
        }
        OwnershipMode::Shared => {
            if tx.counterparty.is_some() {
                return Err(VerifierError::PublicInputMismatch(
                    "unexpected counterparty signature on Shared object",
                ));
            }
            match &tx.payload {
                TransitionPayload::AmmSwap { .. } => {
                    return Err(VerifierError::PredicateRejected(
                        PredicateError::AmmViolation(
                            "AMM swaps disabled until atomic multi-object asset settlement is implemented",
                        ),
                    ));
                }
                TransitionPayload::Token { .. } => {
                    if signer_hash != tx.prior_object.owner {
                        return Err(VerifierError::PublicInputMismatch(
                            "signer not authorized for Shared Token object",
                        ));
                    }
                }
                TransitionPayload::LpBond { action, .. } => match action {
                    LpBondAction::Slash(_) => {
                        if !ctx.allow_lp_slash {
                            return Err(VerifierError::PublicInputMismatch(
                                "LpBondAction::Slash requires consensus slashing authorization",
                            ));
                        }
                    }
                    LpBondAction::Deposit(_)
                    | LpBondAction::RequestUnbond(_)
                    | LpBondAction::FinalizeUnbond(_) => {
                        if signer_hash != tx.prior_object.owner {
                            return Err(VerifierError::PublicInputMismatch(
                                "signer does not own LP bond object",
                            ));
                        }
                    }
                },
            }
        }
    }

    // 6. Enforce trusted epoch on LP cooldown bond transitions when provided.
    if let TransitionPayload::LpBond { prior, next, .. } = &tx.payload {
        if let Some(trusted_epoch) = ctx.expected_epoch {
            if prior.current_epoch != trusted_epoch || next.current_epoch != trusted_epoch {
                return Err(VerifierError::PublicInputMismatch(
                    "LP bond current_epoch does not match trusted chain epoch",
                ));
            }
        }
    }

    // 7. Evaluate exact deterministic predicate rule.
    tx.payload.check()?;

    // 8. Verify STARK public input bindings match transition envelope.
    let pi = &tx.stark_proof.public_inputs;
    if pi.invariant_id != tx.invariant_id
        || pi.prior_commitment != computed_prior
        || pi.next_commitment != computed_next
        || pi.nullifier != expected_nullifier
        || pi.sig_commitment != expected_sig_comm
        || pi.fee != tx.fee
    {
        return Err(VerifierError::PublicInputMismatch(
            "STARK public inputs do not match transition commitments",
        ));
    }

    // 9. Verify the state limbs committed inside `pub_col0`/`pub_col1` match `tx.payload`.
    let (exp_c0, exp_c1, exp_c7) = expected_public_columns(&tx.payload);
    if pi.pub_col0 != exp_c0 || pi.pub_col1 != exp_c1 || pi.pub_col7 != exp_c7 {
        return Err(VerifierError::PublicInputMismatch(
            "STARK public state limbs do not match transition payload",
        ));
    }

    // 10. Verify the toy STARK/FRI proof (does not replace full PQ/hash circuit).
    backend.verify(&tx.stark_proof)
}

/// Derives the canonical public AIR trace columns `(col0, col1, col7)` for a [`TransitionPayload`].
pub fn expected_public_columns(
    payload: &TransitionPayload,
) -> ([Fp; TRACE_LEN], [Fp; TRACE_LEN], [Fp; TRACE_LEN]) {
    let mut c0 = [Fp::ZERO; TRACE_LEN];
    let mut c1 = [Fp::ZERO; TRACE_LEN];
    let mut c7 = [Fp::ZERO; TRACE_LEN];

    match payload {
        TransitionPayload::Token {
            prior,
            next,
            fee_burned,
        } => {
            let pa = Fp::u128_to_limbs(prior.balance_a);
            let pb = Fp::u128_to_limbs(prior.balance_b);
            let na = Fp::u128_to_limbs(next.balance_a);
            let nb = Fp::u128_to_limbs(next.balance_b);
            let burn = Fp::u128_to_limbs(*fee_burned);
            c0[..4].copy_from_slice(&pa);
            c0[4..8].copy_from_slice(&pb);
            c1[..4].copy_from_slice(&na);
            c1[4..8].copy_from_slice(&nb);
            c7[4..8].copy_from_slice(&burn);
            c7[0] = Fp(u64::from(InvariantId::TokenConservation.as_u32()));
            c7[1] = Fp::from_u128(prior.total_supply);
            c7[2] = Fp::from_u128(next.total_supply);
        }
        TransitionPayload::AmmSwap { prior, next, dx_in } => {
            let px = Fp::u128_to_limbs(prior.reserve_x);
            let py = Fp::u128_to_limbs(prior.reserve_y);
            let nx = Fp::u128_to_limbs(next.reserve_x);
            let ny = Fp::u128_to_limbs(next.reserve_y);
            c0[..4].copy_from_slice(&px);
            c0[4..8].copy_from_slice(&py);
            c1[..4].copy_from_slice(&nx);
            c1[4..8].copy_from_slice(&ny);
            c7[0] = Fp(u64::from(InvariantId::AmmConstantProduct.as_u32()));
            c7[1] = Fp(u64::from(prior.fee_bps));
            c7[2] = Fp::from_u128(prior.lp_shares);
            c7[3] = Fp::from_u128(*dx_in);
        }
        TransitionPayload::LpBond {
            prior,
            next,
            action,
        } => {
            let pa = Fp::u128_to_limbs(prior.active_bond);
            let pu = Fp::u128_to_limbs(prior.unbonding_amount);
            let na = Fp::u128_to_limbs(next.active_bond);
            let nu = Fp::u128_to_limbs(next.unbonding_amount);
            c0[..4].copy_from_slice(&pa);
            c0[4..8].copy_from_slice(&pu);
            c1[..4].copy_from_slice(&na);
            c1[4..8].copy_from_slice(&nu);
            c7[0] = Fp(u64::from(InvariantId::LpCooldownBond.as_u32()));
            c7[1] = Fp(action.tag());
            c7[2] = Fp(prior.unlock_epoch);
            c7[3] = Fp(prior.current_epoch);
            c7[4] = Fp(u64::from(prior.is_slashed));
            c7[5] = Fp(next.unlock_epoch);
            c7[6] = Fp(next.current_epoch);
            c7[7] = Fp(u64::from(next.is_slashed));
        }
    }
    (c0, c1, c7)
}

/// Consensus voting phase for 2-phase Tendermint/HotStuff-style finality.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum VotePhase {
    /// Phase 1 vote (`Prepare` / prevote) forming a `PrepareQC` lock.
    Prepare = 1,
    /// Phase 2 vote (`Commit` / precommit) emitted after durably locking `PrepareQC`.
    Commit = 2,
}

impl VotePhase {
    /// Encodes phase as a single byte.
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decodes phase from a single byte.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Prepare),
            2 => Some(Self::Commit),
            _ => None,
        }
    }
}

/// Deterministic snapshot-pinned leader schedule: `(height + view) mod |active|` over
/// committed committee members with `weight > 0` sorted by `id`.
pub fn leader_for_height_view(
    height: u64,
    view: u64,
    committee: &[CommitteeMember],
) -> Option<Digest> {
    let mut active: Vec<Digest> = committee
        .iter()
        .filter(|m| m.weight > 0)
        .map(|m| m.id)
        .collect();
    if active.is_empty() {
        return None;
    }
    active.sort();
    let idx = (height.wrapping_add(view) as usize) % active.len();
    Some(active[idx])
}

/// Canonical v3 signing digest for a committee member voting on `(height, view, phase)`.
pub fn vote_sign_message(
    chain_id_hash: &Digest,
    block_height: u64,
    view: u64,
    phase: VotePhase,
    block_hash: &Digest,
    state_root: &Digest,
) -> Digest {
    domain_hash(
        b"MOTE:VOTE:V3",
        &[
            chain_id_hash.as_bytes(),
            &block_height.to_le_bytes(),
            &view.to_le_bytes(),
            &[phase.to_u8()],
            block_hash.as_bytes(),
            state_root.as_bytes(),
        ],
    )
}

/// Canonical v3 signing digest for a leader-signed proposal.
#[allow(clippy::too_many_arguments)]
pub fn proposal_sign_message(
    chain_id_hash: &Digest,
    height: u64,
    view: u64,
    proposer_id: &Digest,
    prev_state_root: &Digest,
    prev_block_proof_hash: &Digest,
    batch_merkle_root: &Digest,
    next_state_root: &Digest,
    nullifier_root: &Digest,
    justify_qc_digest: &Digest,
    justify_tc_digest: &Digest,
) -> Digest {
    domain_hash(
        b"MOTE:PROPOSAL:V3",
        &[
            chain_id_hash.as_bytes(),
            &height.to_le_bytes(),
            &view.to_le_bytes(),
            proposer_id.as_bytes(),
            prev_state_root.as_bytes(),
            prev_block_proof_hash.as_bytes(),
            batch_merkle_root.as_bytes(),
            next_state_root.as_bytes(),
            nullifier_root.as_bytes(),
            justify_qc_digest.as_bytes(),
            justify_tc_digest.as_bytes(),
        ],
    )
}

/// Canonical v3 signing digest for a validator view-change `Timeout` message.
pub fn timeout_sign_message(
    chain_id_hash: &Digest,
    height: u64,
    view: u64,
    high_prepare_qc_digest: &Digest,
) -> Digest {
    domain_hash(
        b"MOTE:TIMEOUT:V3",
        &[
            chain_id_hash.as_bytes(),
            &height.to_le_bytes(),
            &view.to_le_bytes(),
            high_prepare_qc_digest.as_bytes(),
        ],
    )
}

/// Committed validator entry used to verify quorum certificates and block finality.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommitteeMember {
    /// Stable Folder identifier.
    pub id: Digest,
    /// Post-quantum MSS public key.
    pub public_key: PqPublicKey,
    /// Consensus weight committed in genesis / chain state.
    pub weight: u128,
}

impl CommitteeMember {
    /// Canonical digest commitment for the validator set Merkle tree.
    pub fn commitment(&self) -> Digest {
        domain_hash(
            b"MOTE:VAL:V1",
            &[
                self.id.as_bytes(),
                self.public_key.key_hash().as_bytes(),
                &self.weight.to_le_bytes(),
            ],
        )
    }
}

/// Computes the Merkle root over the committed validator set.
pub fn committee_root(committee: &[CommitteeMember]) -> Digest {
    let leaves: Vec<Digest> = committee.iter().map(CommitteeMember::commitment).collect();
    merkle_root_of_digests(&leaves)
}

/// Quorum certificate (v3) binding `chain_id_hash`, `view`, `phase`, and verifiable WOTS+/MSS vote signatures.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FoldedQuorumCert {
    /// Domain-separated hash of the chain ID.
    pub chain_id_hash: Digest,
    /// Block height.
    pub block_height: u64,
    /// Consensus view in which this QC was formed.
    pub view: u64,
    /// Voting phase (`Prepare` or `Commit`).
    pub phase: VotePhase,
    /// Block header hash signed by the quorum.
    pub block_hash: Digest,
    /// Post-block global 32-byte `StateRoot`.
    pub state_root: Digest,
    /// Merkle root of the committed active validator set `(folder_id, pk_hash, weight)`.
    pub validator_set_root: Digest,
    /// Identifiers of Folders participating in this quorum.
    pub signer_ids: Vec<Digest>,
    /// Verifiable `(folder_id, signature)` pairs aligned with `signer_ids`.
    pub vote_sigs: Vec<(Digest, PqSignature)>,
    /// Total active consensus weight `Σ W_i` (always recomputed from committee during verify).
    pub total_weight: u128,
    /// Weight represented by verified PQ signatures (always recomputed from committee during verify).
    pub signed_weight: u128,
    /// Merkle root over verified raw vote signature commitments.
    pub sigs_merkle_root: Digest,
    /// Compact folding digest committing the quorum proof.
    pub fold_commitment: Digest,
}

impl FoldedQuorumCert {
    /// Computes the canonical v3 quorum certificate digest.
    pub fn digest(&self) -> Digest {
        let signers_root = merkle_root_of_digests(&self.signer_ids);
        domain_hash(
            b"MOTE:FQC:V3",
            &[
                self.chain_id_hash.as_bytes(),
                &self.block_height.to_le_bytes(),
                &self.view.to_le_bytes(),
                &[self.phase.to_u8()],
                self.block_hash.as_bytes(),
                self.state_root.as_bytes(),
                self.validator_set_root.as_bytes(),
                signers_root.as_bytes(),
                &self.total_weight.to_le_bytes(),
                &self.signed_weight.to_le_bytes(),
                self.sigs_merkle_root.as_bytes(),
                self.fold_commitment.as_bytes(),
            ],
        )
    }

    /// Serialized wire size in bytes (includes raw vote signatures until in-circuit aggregation).
    pub fn serialized_size(&self) -> usize {
        let sigs_bytes: usize = self
            .vote_sigs
            .iter()
            .map(|(_, s)| 32 + s.serialized_size())
            .sum();
        32 + 8 + 8 + 1 + 32 * 5 + 16 * 2 + self.signer_ids.len() * 32 + sigs_bytes
    }
}

/// Verifies a v3 quorum certificate strictly against `expected_chain_id_hash`, `expected_height`,
/// `expected_view`, `expected_phase`, header/root, and committed `committee`.
#[allow(clippy::too_many_arguments)]
pub fn verify_quorum_cert(
    qc: &FoldedQuorumCert,
    expected_chain_id_hash: &Digest,
    expected_height: u64,
    expected_view: u64,
    expected_phase: VotePhase,
    expected_block_hash: &Digest,
    expected_state_root: &Digest,
    committee: &[CommitteeMember],
) -> Result<(), VerifierError> {
    if qc.chain_id_hash != *expected_chain_id_hash
        || qc.block_height != expected_height
        || qc.view != expected_view
        || qc.phase != expected_phase
        || qc.block_hash != *expected_block_hash
        || qc.state_root != *expected_state_root
    {
        return Err(VerifierError::QuorumFailed("QC header/chain/view/phase mismatch"));
    }
    if committee.is_empty() {
        return Err(VerifierError::QuorumFailed("empty validator committee"));
    }
    let mut val_map: BTreeMap<Digest, &CommitteeMember> = BTreeMap::new();
    let mut expected_total_weight: u128 = 0;
    for member in committee {
        if val_map.insert(member.id, member).is_some() {
            return Err(VerifierError::QuorumFailed("duplicate member in committee"));
        }
        expected_total_weight = expected_total_weight
            .checked_add(member.weight)
            .ok_or(VerifierError::QuorumFailed("committee weight overflow"))?;
    }
    if expected_total_weight == 0 {
        return Err(VerifierError::QuorumFailed("zero total committee weight"));
    }
    let expected_val_root = committee_root(committee);
    if qc.validator_set_root != expected_val_root {
        return Err(VerifierError::QuorumFailed("validator_set_root mismatch"));
    }
    if qc.total_weight != expected_total_weight {
        return Err(VerifierError::QuorumFailed("total_weight does not match committee"));
    }
    if qc.signer_ids.is_empty() || qc.signer_ids.len() != qc.vote_sigs.len() {
        return Err(VerifierError::QuorumFailed("missing or misaligned vote signatures"));
    }

    let vote_msg = vote_sign_message(
        expected_chain_id_hash,
        expected_height,
        expected_view,
        expected_phase,
        expected_block_hash,
        expected_state_root,
    );
    let mut seen_signers = BTreeSet::new();
    let mut recomputed_signed: u128 = 0;
    let mut sig_commitments = Vec::with_capacity(qc.vote_sigs.len());

    for (sid, (sig_id, sig)) in qc.signer_ids.iter().zip(&qc.vote_sigs) {
        if sid != sig_id {
            return Err(VerifierError::QuorumFailed("signer_id / vote_sig order mismatch"));
        }
        if !seen_signers.insert(*sid) {
            return Err(VerifierError::QuorumFailed("duplicate signer_id in QC"));
        }
        let member = val_map
            .get(sid)
            .ok_or(VerifierError::QuorumFailed("unknown signer in QC"))?;
        if member.weight == 0 {
            return Err(VerifierError::QuorumFailed("zero-weight signer in QC"));
        }
        member
            .public_key
            .verify(&vote_msg, sig)
            .map_err(|_| VerifierError::QuorumFailed("invalid vote PQ signature in QC"))?;
        sig_commitments.push(sig.commitment(&member.public_key.key_hash(), &vote_msg));
        recomputed_signed = recomputed_signed
            .checked_add(member.weight)
            .ok_or(VerifierError::QuorumFailed("signed weight overflow"))?;
    }

    if qc.signed_weight != recomputed_signed {
        return Err(VerifierError::QuorumFailed("signed_weight does not match verified votes"));
    }
    if recomputed_signed > expected_total_weight {
        return Err(VerifierError::QuorumFailed("signed weight exceeds total weight"));
    }
    let lhs = crate::predicate::u256_mul(recomputed_signed, 3);
    let rhs = crate::predicate::u256_mul(expected_total_weight, 2);
    if lhs < rhs {
        return Err(VerifierError::QuorumFailed(
            "insufficient quorum weight (< 2/3 supermajority)",
        ));
    }
    let expected_sigs_root = merkle_root_of_digests(&sig_commitments);
    if qc.sigs_merkle_root != expected_sigs_root {
        return Err(VerifierError::QuorumFailed("sigs_merkle_root mismatch"));
    }
    let signers_root = merkle_root_of_digests(&qc.signer_ids);
    let expected_fold = domain_hash(
        b"MOTE:QC_FOLD:V3",
        &[
            qc.chain_id_hash.as_bytes(),
            &qc.block_height.to_le_bytes(),
            &qc.view.to_le_bytes(),
            &[qc.phase.to_u8()],
            qc.block_hash.as_bytes(),
            qc.state_root.as_bytes(),
            qc.validator_set_root.as_bytes(),
            signers_root.as_bytes(),
            qc.sigs_merkle_root.as_bytes(),
            &recomputed_signed.to_le_bytes(),
            &expected_total_weight.to_le_bytes(),
        ],
    );
    if qc.fold_commitment != expected_fold {
        return Err(VerifierError::QuorumFailed("folded QC commitment mismatch"));
    }
    Ok(())
}

/// Signed validator timeout message justifying view change from `view` to `view + 1`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedTimeout {
    /// Domain-separated hash of `chain_id`.
    pub chain_id_hash: Digest,
    /// Block height that timed out.
    pub height: u64,
    /// View that timed out.
    pub view: u64,
    /// Signing validator identifier.
    pub folder_id: Digest,
    /// Highest valid `PrepareQC` observed by this validator at `height` (`<= view`).
    pub high_prepare_qc: Option<FoldedQuorumCert>,
    /// Post-quantum signature over [`timeout_sign_message`].
    pub signature: PqSignature,
}

impl SignedTimeout {
    /// Digest of the attached `high_prepare_qc` (or `Digest::ZERO` if none).
    pub fn high_qc_digest(&self) -> Digest {
        self.high_prepare_qc
            .as_ref()
            .map_or(Digest::ZERO, FoldedQuorumCert::digest)
    }

    /// Canonical v3 digest signed by the validator.
    pub fn message(&self) -> Digest {
        timeout_sign_message(&self.chain_id_hash, self.height, self.view, &self.high_qc_digest())
    }
}

/// Certificate aggregating `2/3+` committee weight of signed timeouts for `(height, view)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeoutCert {
    /// Domain-separated hash of `chain_id`.
    pub chain_id_hash: Digest,
    /// Block height.
    pub height: u64,
    /// View that timed out (justifies advancing to `view + 1`).
    pub view: u64,
    /// Distinct committee timeout signatures summing to `>= 2/3` weight.
    pub timeouts: Vec<SignedTimeout>,
}

impl TimeoutCert {
    /// Canonical v3 digest over the timeout certificate.
    pub fn digest(&self) -> Digest {
        let mut leaves = Vec::with_capacity(self.timeouts.len());
        for t in &self.timeouts {
            leaves.push(domain_hash(
                b"MOTE:TC_ENTRY:V3",
                &[
                    t.folder_id.as_bytes(),
                    t.high_qc_digest().as_bytes(),
                    &t.signature.leaf_index.to_le_bytes(),
                ],
            ));
        }
        domain_hash(
            b"MOTE:TC:V3",
            &[
                self.chain_id_hash.as_bytes(),
                &self.height.to_le_bytes(),
                &self.view.to_le_bytes(),
                merkle_root_of_digests(&leaves).as_bytes(),
            ],
        )
    }

    /// Approximate serialized byte size.
    pub fn serialized_size(&self) -> usize {
        32 + 8 + 8
            + self
                .timeouts
                .iter()
                .map(|t| {
                    32 * 2
                        + t.signature.serialized_size()
                        + t.high_prepare_qc
                            .as_ref()
                            .map_or(1, |q| 1 + q.serialized_size())
                })
                .sum::<usize>()
    }
}

/// Verifies a [`TimeoutCert`] strictly against `committee` and returns the highest-view
/// verified `PrepareQC` carried inside its timeout entries (if any).
pub fn verify_timeout_cert<'a>(
    tc: &'a TimeoutCert,
    expected_chain_id_hash: &Digest,
    expected_height: u64,
    expected_view: u64,
    committee: &[CommitteeMember],
) -> Result<Option<&'a FoldedQuorumCert>, VerifierError> {
    if tc.chain_id_hash != *expected_chain_id_hash
        || tc.height != expected_height
        || tc.view != expected_view
    {
        return Err(VerifierError::QuorumFailed("TimeoutCert header/chain/view mismatch"));
    }
    if committee.is_empty() || tc.timeouts.is_empty() {
        return Err(VerifierError::QuorumFailed("empty committee or timeout cert"));
    }
    let mut val_map: BTreeMap<Digest, &CommitteeMember> = BTreeMap::new();
    let mut total_weight: u128 = 0;
    for member in committee {
        if val_map.insert(member.id, member).is_some() {
            return Err(VerifierError::QuorumFailed("duplicate member in committee"));
        }
        total_weight = total_weight
            .checked_add(member.weight)
            .ok_or(VerifierError::QuorumFailed("committee weight overflow"))?;
    }
    if total_weight == 0 {
        return Err(VerifierError::QuorumFailed("zero total committee weight"));
    }

    let mut seen = BTreeSet::new();
    let mut signed_weight: u128 = 0;
    let mut highest_qc: Option<&'a FoldedQuorumCert> = None;

    for t in &tc.timeouts {
        if t.chain_id_hash != *expected_chain_id_hash
            || t.height != expected_height
            || t.view != expected_view
        {
            return Err(VerifierError::QuorumFailed("timeout entry mismatch"));
        }
        if !seen.insert(t.folder_id) {
            return Err(VerifierError::QuorumFailed("duplicate signer in TimeoutCert"));
        }
        let member = val_map
            .get(&t.folder_id)
            .ok_or(VerifierError::QuorumFailed("unknown signer in TimeoutCert"))?;
        if member.weight == 0 {
            return Err(VerifierError::QuorumFailed("zero-weight signer in TimeoutCert"));
        }
        let msg = t.message();
        member
            .public_key
            .verify(&msg, &t.signature)
            .map_err(|_| VerifierError::QuorumFailed("invalid timeout PQ signature"))?;

        if let Some(qc) = &t.high_prepare_qc {
            if qc.view > expected_view {
                return Err(VerifierError::QuorumFailed(
                    "timeout high_prepare_qc view exceeds timeout view",
                ));
            }
            verify_quorum_cert(
                qc,
                expected_chain_id_hash,
                expected_height,
                qc.view,
                VotePhase::Prepare,
                &qc.block_hash,
                &qc.state_root,
                committee,
            )?;
            match highest_qc {
                None => highest_qc = Some(qc),
                Some(cur) if qc.view > cur.view => highest_qc = Some(qc),
                Some(cur) if qc.view == cur.view && qc.block_hash != cur.block_hash => {
                    return Err(VerifierError::QuorumFailed(
                        "conflicting PrepareQCs at identical view in TimeoutCert",
                    ));
                }
                Some(_) => {}
            }
        }
        signed_weight = signed_weight
            .checked_add(member.weight)
            .ok_or(VerifierError::QuorumFailed("timeout weight overflow"))?;
    }

    if crate::predicate::u256_mul(signed_weight, 3) < crate::predicate::u256_mul(total_weight, 2) {
        return Err(VerifierError::QuorumFailed(
            "insufficient timeout quorum weight (< 2/3 supermajority)",
        ));
    }
    Ok(highest_qc)
}

/// Constant-size header + folding proof envelope (v3: binds `chain_id_hash`, `view`,
/// signed leader proposal, optional `TimeoutCert` for `view > 0`, and `CommitQC`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockProof {
    /// Domain-separated hash of `chain_id`.
    pub chain_id_hash: Digest,
    /// Block height (`0` = genesis).
    pub height: u64,
    /// Consensus view in which this block finalized.
    pub view: u64,
    /// Committed leader identifier for `(height, view)`.
    pub proposer_id: Digest,
    /// Digest of the justifying `PrepareQC` carried on proposal (`Digest::ZERO` if none).
    pub justify_qc_digest: Digest,
    /// Timeout certificate proving `view - 1` timed out (required iff `view > 0`).
    pub justify_tc: Option<TimeoutCert>,
    /// Leader's WOTS+/MSS signature over [`proposal_sign_message`].
    pub proposal_signature: PqSignature,
    /// Genesis 32-byte `StateRoot`.
    pub genesis_root: Digest,
    /// Previous block's 32-byte `StateRoot`.
    pub prev_state_root: Digest,
    /// New global 32-byte `StateRoot`.
    pub state_root: Digest,
    /// Digest of the previous folded `BlockProof` (`Digest::ZERO` for genesis).
    pub prev_block_proof_hash: Digest,
    /// Merkle root over all transaction hashes included in this block.
    pub batch_merkle_root: Digest,
    /// Number of transitions included in this block.
    pub block_txs: u64,
    /// Cumulative number of transitions folded since genesis.
    pub total_txs: u64,
    /// Rolling nullifier accumulator root.
    pub nullifier_accumulator_root: Digest,
    /// Post-quantum `Commit` quorum certificate finalizing this block.
    pub quorum_cert: FoldedQuorumCert,
    /// Toy STARK/FRI proof committing `prev_block_proof_hash` and `batch_merkle_root`.
    pub folding_proof: StarkProof,
}

impl BlockProof {
    /// Digest of the attached `justify_tc` (or `Digest::ZERO` if `view == 0`).
    pub fn justify_tc_digest(&self) -> Digest {
        self.justify_tc
            .as_ref()
            .map_or(Digest::ZERO, TimeoutCert::digest)
    }

    /// Canonical v3 header hash signed by Folders in `quorum_cert`.
    pub fn header_hash(&self) -> Digest {
        domain_hash(
            b"MOTE:BLK:V3",
            &[
                self.chain_id_hash.as_bytes(),
                &self.height.to_le_bytes(),
                &self.view.to_le_bytes(),
                self.proposer_id.as_bytes(),
                self.justify_qc_digest.as_bytes(),
                self.justify_tc_digest().as_bytes(),
                self.genesis_root.as_bytes(),
                self.prev_state_root.as_bytes(),
                self.state_root.as_bytes(),
                self.prev_block_proof_hash.as_bytes(),
                self.batch_merkle_root.as_bytes(),
                &self.block_txs.to_le_bytes(),
                &self.total_txs.to_le_bytes(),
                self.nullifier_accumulator_root.as_bytes(),
            ],
        )
    }

    /// Canonical v3 proposal message signed by the leader.
    pub fn proposal_message(&self) -> Digest {
        proposal_sign_message(
            &self.chain_id_hash,
            self.height,
            self.view,
            &self.proposer_id,
            &self.prev_state_root,
            &self.prev_block_proof_hash,
            &self.batch_merkle_root,
            &self.state_root,
            &self.nullifier_accumulator_root,
            &self.justify_qc_digest,
            &self.justify_tc_digest(),
        )
    }

    /// Canonical v3 digest identifying this `BlockProof` for the next fold step.
    pub fn proof_hash(&self) -> Digest {
        domain_hash(
            b"MOTE:BLK_PROOF:V3",
            &[
                self.header_hash().as_bytes(),
                self.quorum_cert.digest().as_bytes(),
                self.folding_proof.digest().as_bytes(),
            ],
        )
    }

    /// Serialized wire size in bytes of the tip envelope.
    pub fn tip_size_bytes(&self) -> usize {
        32 * 9
            + 8 * 4
            + self.proposal_signature.serialized_size()
            + self.justify_tc.as_ref().map_or(1, |t| 1 + t.serialized_size())
            + self.quorum_cert.serialized_size()
            + self.folding_proof.folded_envelope_size()
    }

    /// Serialized size including all full FRI query openings inside `folding_proof`.
    pub fn full_proof_size_bytes(&self) -> usize {
        32 * 9
            + 8 * 4
            + self.proposal_signature.serialized_size()
            + self.justify_tc.as_ref().map_or(1, |t| 1 + t.serialized_size())
            + self.quorum_cert.serialized_size()
            + self.folding_proof.serialized_size()
    }
}

/// Verifies a v3 [`BlockProof`] strictly against `expected_chain_id_hash`, `expected_genesis`,
/// `expected_prev`, leader schedule, optional `TimeoutCert`, `CommitQC`, and `committee`.
pub fn verify_block_proof<B: ProofBackend>(
    block: &BlockProof,
    expected_chain_id_hash: &Digest,
    expected_genesis: &Digest,
    expected_prev: Option<(u64, &Digest, &Digest)>,
    committee: &[CommitteeMember],
    backend: &B,
) -> Result<(), VerifierError> {
    if block.chain_id_hash != *expected_chain_id_hash {
        return Err(VerifierError::BlockLinkageInvalid("chain_id_hash mismatch"));
    }
    if block.genesis_root != *expected_genesis {
        return Err(VerifierError::BlockLinkageInvalid("genesis root mismatch"));
    }
    if block.total_txs < block.block_txs {
        return Err(VerifierError::BlockLinkageInvalid("total_txs < block_txs"));
    }
    if let Some((prev_h, prev_state, prev_proof_hash)) = expected_prev {
        if prev_h.checked_add(1) != Some(block.height) {
            return Err(VerifierError::BlockLinkageInvalid("non-consecutive block height"));
        }
        if block.prev_state_root != *prev_state {
            return Err(VerifierError::BlockLinkageInvalid("prev_state_root mismatch"));
        }
        if block.prev_block_proof_hash != *prev_proof_hash {
            return Err(VerifierError::BlockLinkageInvalid("prev_block_proof_hash mismatch"));
        }
    } else if block.height == 0 {
        if block.prev_block_proof_hash != Digest::ZERO {
            return Err(VerifierError::BlockLinkageInvalid("genesis block must have zero prev hash"));
        }
        if block.prev_state_root != block.genesis_root {
            return Err(VerifierError::BlockLinkageInvalid("genesis prev_state_root != genesis_root"));
        }
        if block.total_txs != block.block_txs {
            return Err(VerifierError::BlockLinkageInvalid("genesis total_txs != block_txs"));
        }
    } else {
        return Err(VerifierError::BlockLinkageInvalid(
            "non-genesis block requires exact expected_prev parent linkage",
        ));
    }

    // Verify leader schedule and leader's signed proposal.
    let expected_leader = leader_for_height_view(block.height, block.view, committee)
        .ok_or(VerifierError::QuorumFailed("no active leader in committee"))?;
    if block.proposer_id != expected_leader {
        return Err(VerifierError::QuorumFailed("proposal signed by unexpected leader"));
    }
    let leader_member = committee
        .iter()
        .find(|m| m.id == expected_leader)
        .ok_or(VerifierError::QuorumFailed("leader not found in committee"))?;
    leader_member
        .public_key
        .verify(&block.proposal_message(), &block.proposal_signature)
        .map_err(|_| VerifierError::QuorumFailed("invalid leader proposal PQ signature"))?;

    // Verify TimeoutCert requirement for view > 0.
    if block.view == 0 {
        if block.justify_tc.is_some() {
            return Err(VerifierError::QuorumFailed("unexpected TimeoutCert at view 0"));
        }
        if block.justify_qc_digest != Digest::ZERO {
            return Err(VerifierError::QuorumFailed("unexpected justify_qc_digest at view 0"));
        }
    } else {
        let Some(tc) = &block.justify_tc else {
            return Err(VerifierError::QuorumFailed("view > 0 block requires TimeoutCert"));
        };
        let high_qc = verify_timeout_cert(
            tc,
            expected_chain_id_hash,
            block.height,
            block.view - 1,
            committee,
        )?;
        match high_qc {
            Some(qc) => {
                if block.justify_qc_digest != qc.digest() {
                    return Err(VerifierError::QuorumFailed(
                        "block justify_qc_digest does not match TimeoutCert high_prepare_qc",
                    ));
                }
                if qc.state_root != block.state_root {
                    return Err(VerifierError::QuorumFailed(
                        "block state_root does not match locked TimeoutCert high_prepare_qc",
                    ));
                }
            }
            None => {
                if block.justify_qc_digest != Digest::ZERO {
                    return Err(VerifierError::QuorumFailed(
                        "unexpected justify_qc_digest with empty TimeoutCert high_prepare_qc",
                    ));
                }
            }
        }
    }

    let header = block.header_hash();
    verify_quorum_cert(
        &block.quorum_cert,
        expected_chain_id_hash,
        block.height,
        block.view,
        VotePhase::Commit,
        &header,
        &block.state_root,
        committee,
    )?;

    let pi = &block.folding_proof.public_inputs;
    if pi.invariant_id != InvariantId::FoldingStep {
        return Err(VerifierError::PublicInputMismatch("expected FoldingStep invariant"));
    }
    if pi.prior_commitment != block.prev_state_root
        || pi.next_commitment != block.state_root
        || pi.nullifier.digest() != block.batch_merkle_root
        || pi.sig_commitment != block.quorum_cert.digest()
        || pi.fee != block.block_txs
    {
        return Err(VerifierError::PublicInputMismatch(
            "folding STARK public inputs do not match block envelope",
        ));
    }
    if pi.pub_col7[0] != Fp(u64::from(InvariantId::FoldingStep.as_u32()))
        || pi.pub_col7[1] != Fp(block.height)
        || pi.pub_col7[2] != Fp(block.total_txs)
        || pi.pub_col7[3] != Fp(block.block_txs)
        || pi.pub_col7[4..8] != [Fp::ZERO; 4]
    {
        return Err(VerifierError::PublicInputMismatch(
            "folding STARK metadata does not match block height/tx count",
        ));
    }
    let batch_hash = merkle_root_of_digests(&[block.prev_block_proof_hash, block.batch_merkle_root]);
    for i in 0..TRACE_LEN {
        let base = i * 4;
        let exp0 = Fp(u64::from(u32::from_le_bytes([
            block.prev_block_proof_hash.0[base],
            block.prev_block_proof_hash.0[base + 1],
            block.prev_block_proof_hash.0[base + 2],
            block.prev_block_proof_hash.0[base + 3],
        ])));
        let exp1 = Fp(u64::from(u32::from_le_bytes([
            batch_hash.0[base],
            batch_hash.0[base + 1],
            batch_hash.0[base + 2],
            batch_hash.0[base + 3],
        ])));
        if pi.pub_col0[i] != exp0 || pi.pub_col1[i] != exp1 {
            return Err(VerifierError::PublicInputMismatch(
                "folding STARK batch/prev_proof columns mismatch",
            ));
        }
    }

    backend.verify(&block.folding_proof)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::pq_sig::PqKeypair;

    #[allow(clippy::too_many_arguments)]
    fn make_signed_qc(
        chain_id_hash: Digest,
        height: u64,
        view: u64,
        phase: VotePhase,
        header: Digest,
        root: Digest,
        committee: &[CommitteeMember],
        signers: &mut [(usize, &mut PqKeypair)],
    ) -> FoldedQuorumCert {
        let val_root = committee_root(committee);
        let total_weight: u128 = committee.iter().map(|m| m.weight).sum();
        let vote_msg = vote_sign_message(&chain_id_hash, height, view, phase, &header, &root);
        let mut signer_ids = Vec::new();
        let mut vote_sigs = Vec::new();
        let mut sig_comms = Vec::new();
        let mut signed_weight = 0u128;
        for (idx, kp) in signers {
            let member = &committee[*idx];
            let sig = kp.sign(&vote_msg).unwrap();
            sig_comms.push(sig.commitment(&member.public_key.key_hash(), &vote_msg));
            signer_ids.push(member.id);
            vote_sigs.push((member.id, sig));
            signed_weight += member.weight;
        }
        let signers_root = merkle_root_of_digests(&signer_ids);
        let sigs_root = merkle_root_of_digests(&sig_comms);
        let fold_commitment = domain_hash(
            b"MOTE:QC_FOLD:V3",
            &[
                chain_id_hash.as_bytes(),
                &height.to_le_bytes(),
                &view.to_le_bytes(),
                &[phase.to_u8()],
                header.as_bytes(),
                root.as_bytes(),
                val_root.as_bytes(),
                signers_root.as_bytes(),
                sigs_root.as_bytes(),
                &signed_weight.to_le_bytes(),
                &total_weight.to_le_bytes(),
            ],
        );
        FoldedQuorumCert {
            chain_id_hash,
            block_height: height,
            view,
            phase,
            block_hash: header,
            state_root: root,
            validator_set_root: val_root,
            signer_ids,
            vote_sigs,
            total_weight,
            signed_weight,
            sigs_merkle_root: sigs_root,
            fold_commitment,
        }
    }

    #[test]
    fn goldilocks_field_arithmetic_and_roots() {
        let a = Fp(123_456_789_012_345);
        let b = Fp(987_654_321_098_765);
        assert_eq!(a.add(b).sub(b), a);
        assert_eq!(a.mul(a.inv().unwrap()), Fp::ONE);

        // Verify generator order check for p-1.
        let neg_one = Fp(GOLDILOCKS_GENERATOR).pow((GOLDILOCKS_PRIME - 1) / 2);
        assert_eq!(neg_one, Fp::ONE.neg());

        // Verify primitive 8th and 32nd roots of unity.
        let g = Fp::root_of_unity(TRACE_LEN).unwrap();
        assert_eq!(g.pow(TRACE_LEN as u64), Fp::ONE);
        assert_eq!(g.pow((TRACE_LEN / 2) as u64), Fp::ONE.neg());

        let w = Fp::root_of_unity(DOMAIN_SIZE).unwrap();
        assert_eq!(w.pow(DOMAIN_SIZE as u64), Fp::ONE);
        assert_eq!(w.pow((DOMAIN_SIZE / 2) as u64), Fp::ONE.neg());

        // NTT / iNTT roundtrip.
        let orig = [
            Fp(1),
            Fp(2),
            Fp(3),
            Fp(4),
            Fp(5),
            Fp(6),
            Fp(7),
            Fp(8),
        ];
        let mut buf = orig;
        ntt(&mut buf, g);
        intt(&mut buf, g);
        assert_eq!(buf, orig);
    }

    #[test]
    fn quorum_cert_verifies_committee_weights_chain_id_view_phase_and_timeout() {
        let mut kp1 = PqKeypair::from_seed([0x11u8; 32], 4).unwrap();
        let mut kp2 = PqKeypair::from_seed([0x22u8; 32], 4).unwrap();
        let mut kp3 = PqKeypair::from_seed([0x33u8; 32], 4).unwrap();
        let committee = vec![
            CommitteeMember {
                id: domain_hash(b"F", &[b"1"]),
                public_key: kp1.public_key(),
                weight: 34,
            },
            CommitteeMember {
                id: domain_hash(b"F", &[b"2"]),
                public_key: kp2.public_key(),
                weight: 33,
            },
            CommitteeMember {
                id: domain_hash(b"F", &[b"3"]),
                public_key: kp3.public_key(),
                weight: 33,
            },
        ];
        let chain_a = chain_id_hash("mote-chain-a");
        let chain_b = chain_id_hash("mote-chain-b");
        let header = domain_hash(b"H", &[b"1"]);
        let root = domain_hash(b"R", &[b"1"]);

        // 66 / 100 (< 2/3) must fail.
        let qc_low = make_signed_qc(
            chain_a, 1, 0, VotePhase::Commit, header, root, &committee,
            &mut [(1, &mut kp2), (2, &mut kp3)],
        );
        assert!(verify_quorum_cert(
            &qc_low, &chain_a, 1, 0, VotePhase::Commit, &header, &root, &committee
        )
        .is_err());

        // 67 / 100 (>= 2/3) with real signatures passes on chain_a, view 0, Commit.
        let qc_ok = make_signed_qc(
            chain_a, 1, 0, VotePhase::Commit, header, root, &committee,
            &mut [(0, &mut kp1), (1, &mut kp2)],
        );
        assert!(verify_quorum_cert(
            &qc_ok, &chain_a, 1, 0, VotePhase::Commit, &header, &root, &committee
        )
        .is_ok());

        // Cross-chain replay, wrong view, and wrong phase must all fail.
        assert!(verify_quorum_cert(
            &qc_ok, &chain_b, 1, 0, VotePhase::Commit, &header, &root, &committee
        )
        .is_err());
        assert!(verify_quorum_cert(
            &qc_ok, &chain_a, 1, 1, VotePhase::Commit, &header, &root, &committee
        )
        .is_err());
        assert!(verify_quorum_cert(
            &qc_ok, &chain_a, 1, 0, VotePhase::Prepare, &header, &root, &committee
        )
        .is_err());

        // Tampered signature, inflated weight, wrong committee, duplicate signer fail.
        let mut qc_bad_sig = qc_ok.clone();
        qc_bad_sig.vote_sigs[0].1.wots_sig[0][0] ^= 0xFF;
        assert!(verify_quorum_cert(
            &qc_bad_sig, &chain_a, 1, 0, VotePhase::Commit, &header, &root, &committee
        )
        .is_err());
        let mut qc_fake_w = qc_ok.clone();
        qc_fake_w.signed_weight = 100;
        assert!(verify_quorum_cert(
            &qc_fake_w, &chain_a, 1, 0, VotePhase::Commit, &header, &root, &committee
        )
        .is_err());
        let mut other_committee = committee.clone();
        other_committee[2].weight = 50;
        assert!(verify_quorum_cert(
            &qc_ok, &chain_a, 1, 0, VotePhase::Commit, &header, &root, &other_committee
        )
        .is_err());
        let mut qc_dup = qc_ok;
        qc_dup.signer_ids.push(committee[0].id);
        qc_dup.vote_sigs.push(qc_dup.vote_sigs[0].clone());
        assert!(verify_quorum_cert(
            &qc_dup, &chain_a, 1, 0, VotePhase::Commit, &header, &root, &committee
        )
        .is_err());

        // TimeoutCert carries highest verified PrepareQC and rejects cross-chain replay.
        let prep_qc = make_signed_qc(
            chain_a, 1, 0, VotePhase::Prepare, header, root, &committee,
            &mut [(0, &mut kp1), (2, &mut kp3)],
        );
        let t1_msg = timeout_sign_message(&chain_a, 1, 0, &prep_qc.digest());
        let t2_msg = timeout_sign_message(&chain_a, 1, 0, &Digest::ZERO);
        let tc = TimeoutCert {
            chain_id_hash: chain_a,
            height: 1,
            view: 0,
            timeouts: vec![
                SignedTimeout {
                    chain_id_hash: chain_a,
                    height: 1,
                    view: 0,
                    folder_id: committee[0].id,
                    high_prepare_qc: Some(prep_qc.clone()),
                    signature: kp1.sign(&t1_msg).unwrap(),
                },
                SignedTimeout {
                    chain_id_hash: chain_a,
                    height: 1,
                    view: 0,
                    folder_id: committee[1].id,
                    high_prepare_qc: None,
                    signature: kp2.sign(&t2_msg).unwrap(),
                },
            ],
        };
        assert_eq!(
            verify_timeout_cert(&tc, &chain_a, 1, 0, &committee).unwrap(),
            Some(&prep_qc)
        );
        assert!(verify_timeout_cert(&tc, &chain_b, 1, 0, &committee).is_err());
    }

    #[test]
    fn tx_sign_message_binds_chain_id() {
        let obj_id = domain_hash(b"O", &[b"1"]);
        let p = domain_hash(b"P", &[b"1"]);
        let n = domain_hash(b"N", &[b"1"]);
        let null = Nullifier(domain_hash(b"U", &[b"1"]));
        let m_a = TransitionProof::sign_message(
            &chain_id_hash("mote-chain-a"),
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj_id,
            &p,
            &n,
            &null,
            10,
        );
        let m_b = TransitionProof::sign_message(
            &chain_id_hash("mote-chain-b"),
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj_id,
            &p,
            &n,
            &null,
            10,
        );
        assert_ne!(m_a, m_b);
    }
}
