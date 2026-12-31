# STARK Proof System Migration Plan (`v0.2.0-testnet` -> Production)

> **Status:** Proposal only (awaiting approval before adding external
> dependencies or migrating the proving backend).

## 1. Honest Assessment of the Current Devnet STARK

The current pure-Rust prover in `prover/src/stark.rs` and verifier in
`kernel/src/verifier.rs` is a **non-production toy STARK** built with zero
external dependencies:

| Gap | Current Implementation | Production Requirement |
| :--- | :--- | :--- |
| **Proximity Soundness** | `NUM_QUERIES = 16`, `4×` blowup (`DOMAIN_SIZE = 32`, `TRACE_LEN = 8`) -> naive query bound ≈ `2^-32` (far below cryptographic security) | ≥ **128-bit** post-quantum soundness (e.g., `~64–96` queries at `8×–16×` blowup or calibrated FRI/WHIR/STIR parameters under conjectured/proven proximity gaps + PoW grinding) |
| **In-Circuit Hashing** | BLAKE3 commitments & Merkle paths are checked **outside** the AIR trace | Arithmetize Poseidon2/Rescue-Prime/BLAKE3/Keccak inside the circuit |
| **In-Circuit Signatures** | WOTS+/MSS signatures are verified **directly in Rust** outside the STARK; only `sig_commitment` enters `col 6` | Verify PQ signatures inside the client proof so raw signatures never enter blocks |
| **In-Circuit Invariants** | Only limb-wise subtraction with borrow + public-column equality (`col 0, 1, 7`) is constrained in AIR; full AMM `U256` & LP logic is checked outside in Rust | Constrain full multi-object conservation, `U256` AMM math, ownership, and nullifiers inside the AIR/CCS |
| **Recursive Folding** | `fold_block` creates a new single-step 8-row `StarkProof` linking hashes rather than recursively verifying prior `BlockProof` and batch `TransitionProof` proofs | True IVC / recursive STARK verification of the previous `BlockProof` + all batch transition proofs so light nodes verify one proof with no replay |
| **Zero-Knowledge** | Current trace openings leak raw row evaluations (not blinded/ZK) | Add random trace blinding columns / polynomials where privacy is required |
| **Audit Status** | Unaudited hand-rolled prototype | Audited library + independent circuit review |

## 2. Candidate Audited / Mature Proof Systems

Because adding external crates requires explicit approval (and `crates.io` is
currently offline in this environment), evaluate these options before locking:

1. **Plonky3 (Rust, Goldilocks / BabyBear / KoalaBear + FRI/Circle-STARK):**
   - Modular PCS, lookups, and recursive verifier ecosystem; strong Rust
     performance and active community audits.
   - Trade-off: rapidly evolving API; requires pinning audited commits and
     writing/auditing the custom recursion verifier.
2. **STWO (StarkWare Circle-STARK over Mersenne-31):**
   - High proving throughput on CPUs/GPUs for hash-heavy traces (Poseidon2,
     BLAKE2s/BLAKE3).
   - Trade-off: newer codebase; audit coverage for recursive Mote circuits must
     be verified.
3. **Binius (Binary field Tower STARK / Sumcheck):**
   - Extremely efficient for bit-oriented hashes like BLAKE3 and SHA-256 and
     WOTS+/SPHINCS+ signature verification in-circuit.
   - Trade-off: heavier algebraic complexity and smaller pool of independent
     auditors today.

## 3. Target Security Parameters

- **Conjectured / Proven Soundness:** ≥ **128-bit** classical and ≥ **100–128-bit**
  post-quantum Fiat-Shamir + FRI/STIR soundness (exact formula documented using
  the chosen library's proximity-gap theorem, NOT ad-hoc `blowup^queries`).
- **Proof Size Target:** ≤ **100 KB** recursive tip envelope verified in < **20 ms**
  on commodity CPU and WASM.
- **No Raw PQ Signatures On-Chain:** Every block carries only state roots,
  public nullifiers/headers, and the recursive proof verifying all client
  signatures and invariant transitions.

## 4. Phased Migration Plan

1. **Phase A (Approval & Dependency Pinning):** Select backend (Plonky3 vs. STWO
   vs. Binius), approve external crate additions, pin exact audited versions +
   `Cargo.lock`.
2. **Phase B (Single-Transition AIR):** Implement full invariant constraints +
   Merkle inclusion + nullifier derivation + WOTS+/SLH-DSA verification inside
   `ProofBackend`. Keep `kernel::verifier` differentially testing against
   native Rust predicates.
3. **Phase C (Recursive Block Proof):** Implement recursive verification of
   `(prev_block_proof, batch_transition_proofs[])`, eliminating the need for
   light clients to download/re-execute `transactions`.
4. **Phase D (External Audit & Fuzzing):** Independent cryptographic + circuit
   under-constraining audit, formal constraint checks, and differential fuzzing
   before mainnet claims.
