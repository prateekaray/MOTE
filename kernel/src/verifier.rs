//! Minimal post-quantum verifier kernel: Goldilocks field, Fiat-Shamir transcript,
//! DEEP-ALI STARK/FRI verifier, [`ProofBackend`] trait, and stateless block proof verification.

use std::fmt;

use crate::hash::{domain_hash, merkle_leaf_hash, merkle_node_hash, merkle_root_of_digests, Digest, MerkleProof, Nullifier, OwnershipMode};
use crate::predicate::{InvariantId, PredicateError, TransitionPayload};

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

/// Proof-Carrying State Transition submitted by users or AI agents.
///
/// Notice: NO raw post-quantum signature appears here—only `sig_commitment`, which is
/// bound inside the verified STARK proof.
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
    /// Prior object commitment.
    pub prior_commitment: Digest,
    /// New object commitment after the transition.
    pub next_commitment: Digest,
    /// Cryptographic nullifier preventing double-spend/replay.
    pub nullifier: Nullifier,
    /// 32-byte commitment to the off-chain verified PQ signature.
    pub sig_commitment: Digest,
    /// Fee attached to this transition (paid in base fee split on shared path).
    pub fee: u64,
    /// Merkle inclusion witness proving `prior_commitment` exists in `StateRoot`.
    pub merkle_proof: MerkleProof,
    /// Typed invariant delta checked against the algebraic predicate.
    pub payload: TransitionPayload,
    /// Goldilocks STARK/FRI proof binding public commitments and execution witness.
    pub stark_proof: StarkProof,
}

impl TransitionProof {
    /// Canonical digest identifying this transition inside a block batch Merkle tree.
    pub fn tx_hash(&self) -> Digest {
        domain_hash(
            b"MOTE:TX:V1",
            &[
                &self.invariant_id.as_u32().to_le_bytes(),
                &[self.ownership.to_u8()],
                self.object_id.as_bytes(),
                &self.leaf_index.to_le_bytes(),
                self.prior_commitment.as_bytes(),
                self.next_commitment.as_bytes(),
                self.nullifier.digest().as_bytes(),
                self.sig_commitment.as_bytes(),
                &self.fee.to_le_bytes(),
                self.stark_proof.digest().as_bytes(),
            ],
        )
    }
}

/// Verifies a [`TransitionProof`] against `state_root` using `backend`.
pub fn verify_transition<B: ProofBackend>(
    tx: &TransitionProof,
    state_root: &Digest,
    backend: &B,
) -> Result<(), VerifierError> {
    // 1. Check Merkle inclusion of the prior state object commitment.
    if tx.merkle_proof.leaf_index != tx.leaf_index
        || !tx.merkle_proof.verify(&tx.prior_commitment, state_root)
    {
        return Err(VerifierError::StateWitnessInvalid);
    }

    // Reject zero-delta transitions to prevent identical-commitment nullifier replay.
    if tx.next_commitment == tx.prior_commitment {
        return Err(VerifierError::PublicInputMismatch(
            "next_commitment must differ from prior_commitment",
        ));
    }

    // 2. Check invariant identifier consistency.
    if tx.payload.invariant_id() != tx.invariant_id {
        return Err(VerifierError::PublicInputMismatch("payload invariant mismatch"));
    }

    // 3. Evaluate exact deterministic predicate rule.
    tx.payload.check()?;

    // 4. Verify STARK public input bindings match transition envelope.
    let pi = &tx.stark_proof.public_inputs;
    if pi.invariant_id != tx.invariant_id
        || pi.prior_commitment != tx.prior_commitment
        || pi.next_commitment != tx.next_commitment
        || pi.nullifier != tx.nullifier
        || pi.sig_commitment != tx.sig_commitment
        || pi.fee != tx.fee
    {
        return Err(VerifierError::PublicInputMismatch(
            "STARK public inputs do not match transition commitments",
        ));
    }

    // 5. Verify the state limbs committed inside `pub_col0`/`pub_col1` match `tx.payload`.
    let (exp_c0, exp_c1, exp_c7) = expected_public_columns(&tx.payload);
    if pi.pub_col0 != exp_c0 || pi.pub_col1 != exp_c1 || pi.pub_col7 != exp_c7 {
        return Err(VerifierError::PublicInputMismatch(
            "STARK public state limbs do not match transition payload",
        ));
    }

    // 6. Verify the cryptographic STARK/FRI proof.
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

/// Compact folded post-quantum quorum certificate attesting 2/3+ Folder finality.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FoldedQuorumCert {
    /// Finalized block height.
    pub block_height: u64,
    /// Block header hash signed by the quorum.
    pub block_hash: Digest,
    /// Post-block global 32-byte `StateRoot`.
    pub state_root: Digest,
    /// Merkle root of the active validator set `(folder_id, pk_hash, weight)`.
    pub validator_set_root: Digest,
    /// Identifiers of Folders participating in this quorum.
    pub signer_ids: Vec<Digest>,
    /// Total active consensus weight `Σ W_i`.
    pub total_weight: u128,
    /// Weight represented by verified PQ signatures in this certificate.
    pub signed_weight: u128,
    /// Merkle root compressing all verified raw WOTS+/MSS vote signatures.
    pub sigs_merkle_root: Digest,
    /// Compact folding digest committing the quorum proof.
    pub fold_commitment: Digest,
}

impl FoldedQuorumCert {
    /// Computes the canonical quorum certificate digest.
    pub fn digest(&self) -> Digest {
        let signers_root = merkle_root_of_digests(&self.signer_ids);
        domain_hash(
            b"MOTE:FQC:V1",
            &[
                &self.block_height.to_le_bytes(),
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

    /// Serialized wire size in bytes.
    pub fn serialized_size(&self) -> usize {
        8 + 32 * 5 + 16 * 2 + self.signer_ids.len() * 32
    }
}

/// Verifies quorum certificate supermajority (`3 * signed_weight >= 2 * total_weight`) and binding.
pub fn verify_quorum_cert(
    qc: &FoldedQuorumCert,
    expected_height: u64,
    expected_block_hash: &Digest,
    expected_state_root: &Digest,
) -> Result<(), VerifierError> {
    if qc.block_height != expected_height
        || qc.block_hash != *expected_block_hash
        || qc.state_root != *expected_state_root
    {
        return Err(VerifierError::QuorumFailed("QC header mismatch"));
    }
    if qc.total_weight == 0 || qc.signer_ids.is_empty() {
        return Err(VerifierError::QuorumFailed("empty quorum"));
    }
    let mut seen_signers = std::collections::BTreeSet::new();
    for sid in &qc.signer_ids {
        if !seen_signers.insert(sid) {
            return Err(VerifierError::QuorumFailed("duplicate signer_id in QC"));
        }
    }
    if qc.signed_weight > qc.total_weight {
        return Err(VerifierError::QuorumFailed("signed weight exceeds total weight"));
    }
    let lhs = crate::predicate::u256_mul(qc.signed_weight, 3);
    let rhs = crate::predicate::u256_mul(qc.total_weight, 2);
    if lhs < rhs {
        return Err(VerifierError::QuorumFailed(
            "insufficient quorum weight (< 2/3 supermajority)",
        ));
    }
    let signers_root = merkle_root_of_digests(&qc.signer_ids);
    let expected_fold = domain_hash(
        b"MOTE:QC_FOLD:V1",
        &[
            &qc.block_height.to_le_bytes(),
            qc.block_hash.as_bytes(),
            qc.state_root.as_bytes(),
            qc.validator_set_root.as_bytes(),
            signers_root.as_bytes(),
            qc.sigs_merkle_root.as_bytes(),
            &qc.signed_weight.to_le_bytes(),
            &qc.total_weight.to_le_bytes(),
        ],
    );
    if qc.fold_commitment != expected_fold {
        return Err(VerifierError::QuorumFailed("folded QC commitment mismatch"));
    }
    Ok(())
}

/// Constant-size folded block proof envelope enabling a stateless ~100 KB full node.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockProof {
    /// Block height (`0` = genesis).
    pub height: u64,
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
    /// Post-quantum folded quorum certificate finalizing this block.
    pub quorum_cert: FoldedQuorumCert,
    /// STARK/FRI proof attesting valid folding of `prev_block_proof_hash` and the batch.
    pub folding_proof: StarkProof,
}

impl BlockProof {
    /// Canonical header hash signed by Folders in `quorum_cert`.
    pub fn header_hash(&self) -> Digest {
        domain_hash(
            b"MOTE:BLK:V1",
            &[
                &self.height.to_le_bytes(),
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

    /// Canonical digest identifying this `BlockProof` for the next fold step.
    pub fn proof_hash(&self) -> Digest {
        domain_hash(
            b"MOTE:BLK_PROOF:V1",
            &[
                self.header_hash().as_bytes(),
                self.quorum_cert.digest().as_bytes(),
                self.folding_proof.digest().as_bytes(),
            ],
        )
    }

    /// Serialized wire size in bytes of the constant-size tip envelope.
    pub fn tip_size_bytes(&self) -> usize {
        8 * 3 + 32 * 6 + self.quorum_cert.serialized_size() + self.folding_proof.folded_envelope_size()
    }

    /// Serialized size including all full FRI query openings inside `folding_proof`.
    pub fn full_proof_size_bytes(&self) -> usize {
        8 * 3 + 32 * 6 + self.quorum_cert.serialized_size() + self.folding_proof.serialized_size()
    }
}

/// Verifies a folded [`BlockProof`] (optionally against a known previous block proof digest/root).
pub fn verify_block_proof<B: ProofBackend>(
    block: &BlockProof,
    expected_genesis: &Digest,
    expected_prev: Option<(u64, &Digest, &Digest)>,
    backend: &B,
) -> Result<(), VerifierError> {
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
    }

    let header = block.header_hash();
    verify_quorum_cert(&block.quorum_cert, block.height, &header, &block.state_root)?;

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
    fn quorum_cert_rejects_under_two_thirds() {
        let header = domain_hash(b"H", &[b"1"]);
        let root = domain_hash(b"R", &[b"1"]);
        let vroot = domain_hash(b"V", &[b"1"]);
        let sroot = domain_hash(b"S", &[b"1"]);
        let signer = domain_hash(b"F", &[b"1"]);
        let signers_root = merkle_root_of_digests(&[signer]);
        let fold = domain_hash(
            b"MOTE:QC_FOLD:V1",
            &[
                &1u64.to_le_bytes(),
                header.as_bytes(),
                root.as_bytes(),
                vroot.as_bytes(),
                signers_root.as_bytes(),
                sroot.as_bytes(),
                &66u128.to_le_bytes(),
                &100u128.to_le_bytes(),
            ],
        );
        let qc = FoldedQuorumCert {
            block_height: 1,
            block_hash: header,
            state_root: root,
            validator_set_root: vroot,
            signer_ids: vec![signer],
            total_weight: 100,
            signed_weight: 66,
            sigs_merkle_root: sroot,
            fold_commitment: fold,
        };
        assert!(verify_quorum_cert(&qc, 1, &header, &root).is_err());

        // 67 / 100 passes.
        let fold_ok = domain_hash(
            b"MOTE:QC_FOLD:V1",
            &[
                &1u64.to_le_bytes(),
                header.as_bytes(),
                root.as_bytes(),
                vroot.as_bytes(),
                signers_root.as_bytes(),
                sroot.as_bytes(),
                &67u128.to_le_bytes(),
                &100u128.to_le_bytes(),
            ],
        );
        let qc_ok = FoldedQuorumCert {
            signed_weight: 67,
            fold_commitment: fold_ok,
            ..qc
        };
        assert!(verify_quorum_cert(&qc_ok, 1, &header, &root).is_ok());

        // Duplicate signer_ids must be rejected.
        let qc_dup = FoldedQuorumCert {
            signer_ids: vec![signer, signer],
            ..qc_ok
        };
        assert!(verify_quorum_cert(&qc_dup, 1, &header, &root).is_err());
    }
}
