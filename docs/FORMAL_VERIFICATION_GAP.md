# Formal Verification Gap Analysis (`v0.2.0-testnet`)

> **Status:** Honest disclosure of what Lean 4 specifies vs. what Rust executes
> and what remains unproven.

## 1. Local Toolchain Limitation

In this environment, `lean`, `lake`, and `elan` are **not installed**.
Therefore:
- `lake build` and `#print axioms` verification were **NOT executed locally**.
- `mote check <file.lean>` only scans source syntax for `sorry`/`admit` tokens;
  it is **NOT** a substitute for Lean 4's kernel type checker.
- Run `cd invariants && lake build --wfail` in CI or a machine with Lean 4
  (`leanprover/lean4:v4.14.0`) to machine-check the theorems.

## 2. Source-Bound `InvariantId` Digests (`MOTE:INV:V2`)

As of Commit 5a (`kernel/src/predicate.rs`), `InvariantId::digest()` hashes the
actual bytes of the corresponding Lean 4 source file via `include_bytes!`:
- `TokenConservation` -> `MOTE:INV:V2 || id || include_bytes!("invariants/Mote/TokenConservation.lean")`
- `AmmConstantProduct` -> `MOTE:INV:V2 || id || include_bytes!("invariants/Mote/AmmConstantProduct.lean")`
- `LpCooldownBond` -> `MOTE:INV:V2 || id || include_bytes!("invariants/Mote/LpCooldownBond.lean")`

Modifying any Lean 4 spec changes its `InvariantId::digest()` and invalidates
any genesis JSON pinning the prior digest.

## 3. Known Gaps Between Lean 4 Specs and Rust Kernel

1. **No Mechanical Equivalence Proof:** Rust implementations in
   `kernel/src/predicate.rs` and `kernel/src/verifier.rs` are **NOT** extracted
   from or formally proven equivalent to the Lean 4 specs (e.g., via Aeneas,
   Charon, or Lean-to-C codegen). Equivalence is currently backed only by unit
   and differential property tests in `kernel/src/predicate.rs`.
2. **Arithmetic Representation (`Nat` vs. `u128`/`U256`):** Lean 4 uses
   unbounded `Nat`, whereas Rust uses fixed-width `u128` and `U256`. Overflow
   checks in Rust fail closed (`PredicateError::ArithmeticOverflow`), so Rust
   enforces a strict subset of the unbounded `Nat` transitions.
3. **Authorization & Ownership Rules:** Authorization (`Owned`, `Bilateral`,
   `Shared`, `allow_lp_slash`, `expected_epoch`) is checked in Rust inside
   `kernel/src/verifier.rs` and mirrored as explicit preconditions in the Lean 4
   specs, but cryptographic signature verification itself is NOT formalized in
   Lean 4.
4. **Single-Object Token & Unlinked AMM Model:** Both Lean 4 and Rust currently
   check single-object `TokenState` and pool-only `AmmPoolState`. See
   `docs/MULTI_OBJECT_TOKENS.md` for the proposed multi-object specification.
5. **Unproven Consensus & Networking Layers:** `consensus/`, `network/`,
   `storage/`, `rpc/`, and `prover/` are not formally modeled in Lean 4.
6. **Non-Production STARK Circuit:** `prover/src/stark.rs` does not prove the
   Lean 4 predicates in-circuit. See `docs/PROOF_SYSTEM_MIGRATION.md`.
