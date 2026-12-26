# Mote

**Invariants are Law.**

Mote is a post-quantum, stateless blockchain protocol that deletes the on-chain virtual machine. Instead of deploying imperative bytecode that thousands of validators blindly re-execute, Mote contracts are pure **Lean 4 mathematical invariants**. Users and AI agents generate execution logic locally off-chain and submit tiny, hash-based STARK proofs showing their state transition obeys every touched invariant.

## Why Mote?

Legacy blockchains are trapped in a 2015 abstraction: write imperative code, pray it has no reentrancy or rounding bugs, pay for audits, lock tens of billions of dollars in idle staking collateral, and force validators to re-run every transaction forever.

Mote flips the stack from first principles:

- **Zero-Exploit Contracts (No Bytecode):** On-chain contracts are 10–30 line declarative invariants compiled directly into algebraic verifier predicates. There is no imperative VM in consensus to hijack and no translation gap between formal proofs and deployed code.
- **Liquid, Ephemeral Logic:** Users and AI agents vibecode bespoke multi-party trades, routing paths, and financial instruments locally on the fly—settling atomically without ever deploying or auditing an on-chain contract.
- **100 KB Smartwatch Full Nodes:** Global state is a single 32-byte post-quantum hash root. Every block recursively folds the prior block proof and new transitions into one constant-size (~50–100 KB) hash-based STARK. Any phone or browser tab syncs from genesis with full-node security in milliseconds.
- **100% Post-Quantum from Block 0:** Zero elliptic curves (no ECDSA, BLS, or KZG). Users verify hash-based post-quantum signatures *inside* their client-side STARK, keeping raw kilobyte signatures off-chain.

## What a Mote "Smart Contract" Looks Like

Instead of 2,000 lines of Solidity, an AMM on Mote is a pure conservation and curve invariant checked by Lean 4:

```lean
-- invariants/Mote/AmmConstantProduct.lean
structure AmmPool where
  reserveX : Nat
  reserveY : Nat
  feeBps   : Nat
  lpShares : Nat

def validAmmSwap (prior next : AmmPool) : Prop :=
  prior.wellFormed ∧ next.wellFormed ∧
  next.feeBps = prior.feeBps ∧
  next.lpShares = prior.lpShares ∧
  prior.k ≤ next.k
```

Any client—human wallet, solver, or AI agent—can compute *any* trade or multi-hop route locally and settle it on-chain by attaching a STARK proving `validAmmSwap` holds.

## Consensus: Proof-of-Folding (PoF)

Because validity is enforced cryptographically by client-side STARKs, consensus only handles **ordering, liveness, and finality**—with **0% dead capital locked** and **0% net token inflation**.

1. **Bifurcated Fast-Path (~50 ms):** Owned and bilateral objects (~90% of network activity) bypass global consensus entirely and settle peer-to-peer via asynchronous causal broadcast.
2. **Productive Security Weight:** For contended shared invariants, every Folder node's consensus weight is Sybil-neutral and requires *both* active slashable DeFi liquidity ($B_i$) and rolling 90-day fee-verified folding work ($F_i$):

   $$W_i = \min\big(B_i,\; \kappa \cdot F_i\big)$$

   Active LPs opt into a 1-epoch (~10 min) withdrawal cooldown invariant to back Folders while continuing to earn organic market yield—eliminating idle staking lockups.
3. **Post-Quantum 1-Round Finality (~120 ms):** Hash-based validator votes are recursively folded into a single compact STARK quorum certificate, scaling logarithmically ($O(\log N)$) to 50,000+ consumer nodes.
4. **Automated Slashing (Including 51% Censorship):**
   - **Equivocation:** Correlated slash $\min(1, 3p) \cdot B_i$ and $F_i \leftarrow 0$ (100% burn at $p \ge 33.4\%$).
   - **Censorship:** Succinct **Omission Fraud Proofs** slash 5% of $B_i$ and halve $F_i$ if a Folder excludes valid high-fee gossip intents (`>= 2x` median slot fee for `> 3` consecutive slots).
   - **Liveness Fault:** Offline Folders decay $F_i$ at `4x` normal rate and leak `0.1%` of $B_i$ per missed epoch.

## Comparison

| Dimension | Legacy PoS (Ethereum / Solana) | **Mote (PoF)** |
| :--- | :--- | :--- |
| **Core Model** | Imperative bytecode ("Code is Law") | Declarative Lean 4 specs ("Invariants are Law") |
| **Full-Node State** | Hundreds of GBs to TBs | 32-byte root + ~100 KB recursive STARK |
| **Dead Capital Locked** | 25%–65% of token supply | **0%** (backed by active DeFi liquidity) |
| **Post-Quantum Safety** | Elliptic curves / BLS (vulnerable) | 100% hash-based STARKs & folded PQ votes |
| **51% Censorship Defense** | Social fork required | Instant sunk fee-burn + omission slashing + uncensorable P2P path |

## Quickstart (`v0.1.0-alpha` Devnet)

All Rust crates build and test completely offline with **zero external dependencies** and **zero `unsafe` code**:

```bash
# Run all unit tests and strict Clippy checks
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Install the Mote CLI
cargo install --path ./cli

# Initialize a local devnet genesis StateRoot and PQ keypair
mote init

# Verify a contract invariant (invokes `lean` if installed + built-in static axiom audit)
mote check invariants/Mote/AmmConstantProduct.lean

# Generate and verify a local client-side STARK proof
mote prove --invariant amm --witness examples/amm_swap.json
mote prove --invariant token --witness examples/token_transfer.json

# Fold multiple blocks of shared AMM transitions into a constant-size BlockProof
mote fold --blocks 4 --txs-per-block 3

# Run a simulated stateless devnet and verify genesis-to-tip
mote node --verify-from-genesis --slots 6

# Simulate 34% equivocation or 51% censorship vs. Ethereum PoS
mote simulate-attack --type equivocation
mote simulate-attack --type censorship
```

## Lean 4 Invariants

The `invariants/` package uses pure Lean 4 core (no Mathlib dependency, zero `sorry` axioms):

```bash
cd invariants && lake build
```

## Repository Layout

```text
mote/
├── Cargo.toml     # Zero-dependency Rust workspace manifest
├── invariants/    # Pure Lean 4 invariant specs & proofs (zero sorry)
│   └── Mote/      # Basic, TokenConservation, AmmConstantProduct, LpCooldownBond
├── kernel/        # Minimal PQ verifier kernel (3,546 LOC: BLAKE3, WOTS+/MSS, predicates, STARK/FRI verifier)
├── prover/        # Client-side witness store, Goldilocks STARK/FRI prover, batch folder
├── consensus/     # Proof-of-Folding (PoF), causal fast-path, weights, slashing, 1-round PQ finality
├── cli/           # `mote` CLI (init, check, prove, fold, node, simulate-attack)
├── examples/      # Sample AMM swap and token transfer witness JSON files
└── docs/          # Protocol specification (ARCHITECTURE.md) & tokenomics (TOKENOMICS.md)
```

## Cryptography Backend Note (`v0.1-devnet`)

This prototype implements a self-contained, zero-dependency cryptographic stack:
- **Hash:** Pure-Rust BLAKE3 verified against the official empty, `"abc"`, and multi-chunk (`1025`-byte) test vectors.
- **Post-Quantum Signatures:** WOTS+ (`w = 16`, `67` chains, Winternitz checksum) wrapped in a Merkle Signature Scheme (MSS) with 32-byte root commitments.
- **STARK Proof System:** Goldilocks prime field (`p = 2^64 - 2^32 + 1`), NTT-based Low-Degree Extension (blowup 4), BLAKE3 Merkle commitments, Fiat-Shamir DEEP-ALI quotient check, and 3-round FRI folding with 16 query openings. Prover and verifier are decoupled via `mote_kernel::verifier::ProofBackend` so production circuits (e.g., Plonky3 or Binius) can drop in directly.

## Status & License

Mote is an experimental research protocol (`v0.1.0-alpha`). Do not use in production with real funds.

Dual-licensed under **MIT** and **Apache-2.0**.
