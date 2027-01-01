# Architecture — Mote v0.3 (Draft)

This document maps the specification in
[`Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf`](Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf)
directly onto the workspace crates and records what is prototype-grade vs. required for Mainnet.

## Section-to-Code Mapping

| Whitepaper Section | Concept | Implementation |
|---|---|---|
| §1 | Goals, non-goals, assumptions | No on-chain VM, hash-based crypto only, `<1/3` bonded fault assumption |
| §2 | Versioned objects & 5 kernel checks | `kernel/src/object.rs` (`verify_transition`, `Shared` immutability, no pool delete, spent v0 check, `Vesting`/`Bond` wired) |
| §3 | `PoolInvariant` (asset-bound, `MIN_LOCKED_LP` locked) | `invariants/Mote/PoolInvariant.lean`, `kernel/src/invariant.rs` |
| §4 | Stateless hash-based signatures (SLH-DSA) | `kernel/src/slh_dsa.rs` (reduced research params, redacted `Debug`, zeroize on `Drop`) |
| §4 | Generic `ProofBackend` & light-client checkpoint | `kernel/src/proof.rs` (`ProofBackend::Proof`, order-independent `committee_root`, `verify_light_client`) |
| §5 | Erasure coding, exact-index/depth DAS, storage view | `da/src/erasure.rs` (dedup + checked `GF(2^8)` RS), `da/src/das.rs`, `storage/src/lib.rs` (snapshot + decoupled `votes.v3.wal`) |
| §6 | Two-round BFT + weight-proportional leader sampling | `consensus/src/bft.rs` (`Notarize` → `Finalize`, `select_leader`, `TimeoutCert`) |
| §6 | Owned-object fast path (FastPay) | `consensus/src/fast_path.rs` (`epoch` + `committee_root` bound, `advance_epoch` pruning) |
| §6 | Certificate compression | `prover/src/lib.rs` (`compress_certificate`) |
| §7.1–§7.3 | Bond weights, 1/3 LP cap, 10% total first-loss, 28d/21d, LP+MOTE slashing | `consensus/src/bonds.rs`, `consensus/src/slashing.rs` (21d window, `weight > 0`, LP inactivity leak) |
| §7.4 | Signed FOCIL-style inclusion lists (weighted sampling) | `consensus/src/inclusion_list.rs` |
| §8 | Open folding auction (deadline-gated, open fallback) | `prover/src/lib.rs` (`FoldingAuction`) |
| §9–§10 | 1B cap, validated two-part fees, genesis allocations, vesting | `consensus/src/economics.rs`, `invariants/Mote/Vesting.lean`, `testnet/genesis.json` |

## Explicit Gaps Before Mainnet (§12)

1. **Proof system (`kernel/src/proof.rs`):** `ResearchHashProof` is a non-production, non-zero-knowledge BLAKE3 commitment placeholder behind `ProofBackend`. Mainnet requires a real hash-based STARK/FRI/folding backend with proven soundness bounds (not relying on "up-to-capacity" conjectures disproved in Crites & Stewart 2025, ePrint 2025/2046).
2. **Signatures (`kernel/src/slh_dsa.rs`):** Implements the stateless FORS + WOTS+ hypertree structure with reduced research parameters (`SLH_N=16, FORS_K=8, FORS_A=4, HT_D=2, HT_H_PRIME=2`). Mainnet must use audited FIPS 205 parameters.
3. **Transport (`network/src/lib.rs`):** Challenge-nonce SLH-DSA handshake with allowlisting and per-session `blake3_keyed_hash` frame MACs over **unencrypted** TCP (handshake frames use an unkeyed integrity checksum). Mainnet requires Noise/TLS 1.3 over QUIC with DoS protection.
4. **Formal verification (`invariants/`):** Lean 4 files contain zero `sorry`/`admit`/`axiom` tokens, but `lake build` was not run in this environment because Lean 4 is not installed here. Rust predicates are not formally proven equivalent to the Lean specifications.
5. **Privacy:** Mote v0.3 makes **no privacy claim**. Stripping signatures from public tx bodies keeps witnesses off-chain, not balances or recipients.
6. **Long-term archival:** DAS proves publication at voting time, not multi-year retention. Archival incentives remain an open design problem.
7. **Consensus specification & benchmarks:** Full view-change/reconfiguration proofs and hardware benchmarks remain open launch gates (§12).
