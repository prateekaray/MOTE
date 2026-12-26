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
-- invariants/amm_constant_product.lean
structure PoolState where
  reserveX : Nat
  reserveY : Nat
  totalLP  : Nat

def ConstantProductInvariant (prev next : PoolState) (mintedLP burnedLP : Nat) : Prop :=
  -- 1. Conservation of LP shares
  next.totalLP = prev.totalLP + mintedLP - burnedLP ∧
  -- 2. Swaps (no LP change) never decrease k = x * y
  (mintedLP = 0 ∧ burnedLP = 0 →
    next.reserveX * next.reserveY ≥ prev.reserveX * prev.reserveY) ∧
  -- 3. Non-zero reserves prevent division-by-zero / drain attacks
  next.reserveX > 0 ∧ next.reserveY > 0
```

Any client—human wallet, solver, or AI agent—can compute *any* trade or multi-hop route locally and settle it on-chain by attaching a STARK proving `ConstantProductInvariant` holds.

## Consensus: Proof-of-Folding (PoF)

Because validity is enforced cryptographically by client-side STARKs, consensus only handles **ordering, liveness, and finality**—with **0% dead capital locked** and **0% net token inflation**.

1. **Bifurcated Fast-Path (~50 ms):** Owned and bilateral objects (~90% of network activity) bypass global consensus entirely and settle peer-to-peer via asynchronous causal broadcast.
2. **Productive Security Weight:** For contended shared invariants, every Folder node's consensus weight is Sybil-neutral and requires *both* active slashable DeFi liquidity ($B_i$) and rolling 90-day fee-verified folding work ($F_i$):

   $$W_i = \min\big(B_i,\; \kappa \cdot F_i\big)$$

   Active LPs opt into a 1-epoch (~10 min) withdrawal cooldown invariant to back Folders while continuing to earn organic market yield—eliminating idle staking lockups.
3. **Post-Quantum 1-Round Finality (~120 ms):** Hash-based validator votes are recursively folded into a single ~40 KB STARK quorum certificate, scaling logarithmically ($O(\log N)$) to 50,000+ consumer nodes.
4. **Automated Slashing (Including 51% Censorship):**
   - **Equivocation:** Correlated slash $\min(1, 3p) \cdot B_i$ and $F_i \leftarrow 0$ (100% burn at $p \ge 33.4\%$).
   - **Censorship:** Succinct **Omission Fraud Proofs** slash 5% of $B_i$ per epoch if a Folder excludes valid high-fee gossip intents.

## Comparison

| Dimension | Legacy PoS (Ethereum / Solana) | **Mote (PoF)** |
| :--- | :--- | :--- |
| **Core Model** | Imperative bytecode ("Code is Law") | Declarative Lean 4 specs ("Invariants are Law") |
| **Full-Node State** | Hundreds of GBs to TBs | 32-byte root + ~100 KB recursive STARK |
| **Dead Capital Locked** | 25%–65% of token supply | **0%** (backed by active DeFi liquidity) |
| **Post-Quantum Safety** | Elliptic curves / BLS (vulnerable) | 100% hash-based STARKs & folded PQ votes |
| **51% Censorship Defense** | Social fork required | Instant sunk fee-burn + omission slashing + uncensorable P2P path |

## Quickstart (Devnet Prototype)

```bash
# Install the Mote CLI and Lean 4 invariant toolchain
cargo install --path ./cli

# Verify a contract invariant with zero `sorry` axioms
mote check invariants/amm_constant_product.lean

# Generate a local client-side STARK proof for a state transition
mote prove --invariant amm_constant_product --witness ./tx_witness.json

# Run a 100 KB stateless full node
mote node --verify-from-genesis
```

## Repository Layout

```text
mote/
├── kernel/        # ~5,000-line Lean-verified PQ STARK verifier kernel
├── invariants/    # Standard Invariant Library (ERC-20 equiv, AMM, Lending, DAO)
├── prover/        # Client-side hash-based STARK prover & PQ sig folding
├── consensus/     # Proof-of-Folding (PoF), causal fast-path, & omission proofs
├── cli/           # Developer CLI for checking invariants and running nodes
└── docs/          # Protocol specification, tokenomics, and slashing proofs
```

## Status & License

Mote is an experimental research protocol (`v0.1.0-alpha`). Do not use in production with real funds.

Dual-licensed under **MIT** and **Apache-2.0**.
