# Mote Protocol Architecture (`v0.1.0-alpha`)

## 1. Design Goals

Mote is a **post-quantum, stateless, invariant-first** Layer-1 protocol designed around three constraints:

1. **No imperative VM on-chain:** State transitions are validated strictly against declarative invariants authored in Lean 4 and mirrored in the minimal Rust verifier kernel.
2. **Sub-100 KB full-node verification footprint:** Nodes store only a 32-byte `StateRoot`, the active validator set summary, and the latest constant-size `BlockProof`.
3. **Resilient Proof-of-Folding (PoF) consensus:** Owned and bilateral objects avoid global ordering entirely; shared objects are finalized in one round with post-quantum quorum certificates and Sybil-neutral economic weighting.

## 2. High-Level Data Flow

```text
  [Lean 4 Invariant]                [User / AI Agent (Off-Chain)]
  (0 sorryAx axioms)                holds StateObject + MerkleWitness
          │                                       │
          ▼                                       ▼
   InvariantId +                    Local Execution + WOTS+/MSS Sign
   Algebraic Predicate              + Goldilocks STARK/FRI Prove
          │                                       │
          └──────────────────┬────────────────────┘
                             ▼
               Proof-Carrying State Transition
         (prior/next commitments, nullifier, STARK proof;
             NO raw PQ signature on-chain)
                             │
           ┌─────────────────┴─────────────────┐
           │                                   │
   Owned / Bilateral                    Shared Object
   (1-Round Causal Broadcast)           (Folder Ordering)
           │                                   │
           ▼                                   ▼
   CausalFastPath                     Batch Fold into BlockProof
   (Nullifier Double-Spend Check)     (PrevProof + Batch + FoldedQC)
           │                                   │
           └─────────────────┬─────────────────┘
                             ▼
                  32-byte Global StateRoot
                (Constant-Size Tip Proof ~4 KB)
```

## 3. Cryptographic Primitives

### 3.1 Hash & Accumulator (`kernel/src/hash.rs`)
- **BLAKE3:** Pure-Rust, zero-unsafe implementation of the full BLAKE3 tree hash (IV, 7-round G compression, chunk state, parent chaining, keyed hashing, root flag). Verified against the official empty, `"abc"`, and multi-chunk (`1025` bytes) test vectors.
- **Domain Separation:** Every object commitment, leaf hash, internal Merkle node, nullifier, signature chain, Fiat-Shamir challenge, and block header uses a distinct ASCII prefix (`MOTE:OBJ:V1`, `MOTE:LEAF:V1`, `MOTE:NODE:V1`, `MOTE:NULL:V1`, `MOTE:TX:V1`, `MOTE:BLK:V1`, etc.).
- **Indexed Sparse Merkle Accumulator:** Supports a `2^32`-slot global state tree using precomputed empty subtree hashes so sparse updates execute in `O(depth)` time and memory proportional to populated leaves.

### 3.2 Post-Quantum Signatures (`kernel/src/pq_sig.rs`)
- **WOTS+ (`w = 16`, 256-bit digest):**
  - `len1 = 64` message nibbles + `len2 = 3` base-16 checksum nibbles (`len = 67` hash chains).
  - Domain-separated chained hashing with `pub_seed`, `leaf_index`, `chain_idx`, and `step_idx` bitmask randomization.
  - Exact Winternitz checksum prevents forging any message whose nibbles are all `>=` a signed message's nibbles.
- **Merkle Signature Scheme (MSS):**
  - Aggregates `2^H` WOTS+ one-time keys under a single binary Merkle root (`PqPublicKey`).
  - `PqKeypair` tracks monotonic `next_leaf` index to prevent accidental one-time key reuse.
  - Signatures are committed and verified *inside* the client transition proof so raw ~2.2 KB WOTS+ signatures never bloat shared blocks.

### 3.3 Algebraic Invariants (`kernel/src/predicate.rs`)
Each Lean 4 invariant maps to a deterministic `InvariantId` and canonical byte codec:

| Invariant | ID | Core Rule | Lean 4 Theorem |
|---|---|---|---|
| `TokenConservation` | `1` | `prior_a + prior_b == next_a + next_b` (no mint/burn mismatch) | `conservation_of_supply` |
| `AmmConstantProduct` | `2` | `next_x > 0 ∧ next_y > 0 ∧ next_x * next_y >= prior_x * prior_y` (exact U256) + fee-adjusted swap check | `swap_preserves_k`, `no_drain` |
| `LpCooldownBond` | `3` | `FinalizeUnbond` requires `current_epoch >= unlock_epoch` (≥ 1 epoch cooldown) and `!is_slashed` | `cooldown_prevents_instant_flight` |

### 3.4 STARK / FRI Proof System (`kernel/src/verifier.rs` & `prover/src/stark.rs`)
- **Field:** Goldilocks prime `p = 2^64 - 2^32 + 1` with exact 128-bit modular arithmetic and primitive roots of unity for power-of-two subgroups.
- **Limb Encoding:** Every `u128` balance/reserve is encoded as four `u32` limbs. Since `(2^32 - 1)^2 < p`, pairwise limb products never wrap in `F_p`.
- **AIR Trace & Low-Degree Extension:** Trace columns are interpolated over domain `H` (`|H| = 8`) and evaluated over blowup domain `D` (`|D| = 32`, blowup factor 4) via NTT, committed in a BLAKE3 Merkle tree.
- **Constraint Composition & DEEP-ALI:** Boundary and algebraic transition constraints (conservation equality, non-negative slack `k_next - k_prior = slack`, cooldown epoch inequality, and binding to the `sig_commitment` / `nullifier` / `prior_commitment` / `next_commitment`) are combined with Fiat-Shamir randomness into the quotient polynomial `Q(X) = C(X) / Z_H(X)` and checked at an out-of-domain point `z`.
- **FRI Folding:** Repeatedly folds the DEEP consistency polynomial `f_{k+1}(x^2) = f_k_even(x) + β_k * f_k_odd(x)` with BLAKE3 Merkle commitments down to a constant term, verified with `16` Fiat-Shamir query openings.
- **Modularity:** `kernel::verifier::ProofBackend` abstracts proof verification so production backends (Plonky3, Binius, Winterfell) can replace `HashStarkBackend` without changing consensus or CLI APIs.

### 3.5 Recursive Folding (`prover/src/folder.rs`)
- `BlockProof` folds the prior `BlockProof` hash, current block header, `StateRoot` transition, batch transition Merkle root, and `FoldedQuorumCert` into a constant-size envelope (~3–5 KB).
- `FoldedQuorumCert` verifies all participating Folders' WOTS+/MSS signatures, checks `3 * signed_weight >= 2 * total_weight`, and compresses the signature set into a Merkle root plus compact consistency proof.

## 4. Bifurcated Consensus Engine (`consensus/`)

- **Fast-Path (`causal.rs`):** Owned and bilateral objects bypass Folders entirely. A single round of PQ signature check + nullifier uniqueness check + invariant predicate check settles transfers immediately.
- **Shared-Object Finality (`finality.rs`):** Contended shared objects are batched by Folders, signed in one round, and finalized once weighted PQ votes reach a 2/3 supermajority. Equivocating votes detected during aggregation immediately emit `EquivocationEvidence` and trigger automated slashing.

## 5. `v0.1-devnet` Limitations & Production Roadmap

1. **In-circuit hashing:** In `v0.1-devnet`, WOTS+ verification is bound into the STARK trace via its BLAKE3 commitment and verified directly at the prover/aggregator boundary; production builds replace this with an arithmetized hash (e.g., Poseidon2 / Tip5 / Binius-Keccak) verified directly inside the recursive STARK circuit.
2. **Recursive IVC:** `BlockProof` uses a constant-size algebraic folding envelope binding prior proof root, state delta, and batch proofs rather than a full Plonky3/Nova-style SNARK-of-a-STARK. Every transition proof and every PQ vote signature is verified strictly before folding, and the folded commitment + STARK consistency check reject any mutation.
3. **Network layer:** The CLI simulates multi-slot P2P gossip and Folder voting in-process for deterministic verification and adversarial simulation.
