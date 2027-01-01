# Mote (`v0.3.0-draft`)

An invariant-first, post-quantum settlement protocol rebuilt from scratch in accordance with the **Mote v0.3** whitepaper:
[`docs/Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf`](docs/Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf).

> **Status:** Design draft and zero-dependency research prototype. No performance figure here has been measured, no component has been formally verified end to end, and the proof backend (`ResearchHashProof`), reduced SLH-DSA parameters, and localhost TCP transport are **not production-secure**. Mote v0.3 makes **no privacy claim**. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the exact gap list before Mainnet.

## Core Design (§1–§10)

- **No on-chain VM (§2):** Every versioned object names the immutable digest of the Lean 4 invariant governing it. Every transition checks 5 kernel rules: **conservation**, **authorization** (bound to chain ID, exact inputs/outputs, and expiry), **no replay**, **invariants** before and after, and **resource limits**.
- **Separated pool invariant (§3):** `PoolInvariant` separates swaps (`totalLP` fixed, 0.3% fee on inflows via saturating subtraction) from liquidity changes (`reserve/share` non-decreasing), with pool creation permanently locking `MIN_LOCKED_LP` shares and kernel checks binding `totalLP` and reserve deltas to real asset flows.
- **Stateless hash-based signatures (§4):** Pure-Rust SLH-DSA-inspired construction (FORS + WOTS+ hypertree, zero mutable leaf counter) so backup/restore never risks one-time key reuse. Raw signatures are stripped from public tx bodies into a private witness commitment.
- **Data availability (§5):** Systematic Reed-Solomon erasure coding over `GF(2^8)` with Merkle-committed shards and Data Availability Sampling (DAS) verified before voting.
- **Ordering & finality (§6):**
  - **Shared objects:** Two-round leader-based BFT (`Notarize` → `Finalize`, `> 2/3` bonded weight) with unpredictable, weight-proportional leader sampling.
  - **Owned objects:** FastPay-style consistent broadcast (`> 2/3` cert, conflict locking until epoch end, checkpointed into ordered blocks).
- **Bonds & slashing (§7):** Voting weight equals slashable bond (**fees burned never grant voting power**). MOTE at face value; canonical MOTE/USDC LP shares count only the MOTE side at the lowest epoch TWAP after a haircut, capped at `1/3` of total weight. Operators post `≥ 10%` first-loss capital. `28`-day unbonding `> 21`-day evidence window. Equivocation burns `min(1, 3p)`; inactivity leaks gradually while stalled. **No automatic omission slashing** — censorship resistance uses FOCIL-style inclusion lists.
- **Open folding market (§8):** Proving ("folding") is an open, paid service with a per-slot auction and open-submission fallback; folders carry zero voting power.
- **Economics & genesis (§9–§10):** `1,000,000,000` MOTE cap, two-part fees (base fee burned + service fee split), genesis allocation table (55/15/15/10/5; unvested & reserve tokens cannot vote), and 1-year cliff + 4-year linear vesting.

## Repository Layout

```text
mote/
├── Cargo.toml                 # Zero-dependency workspace (forbid unsafe_code)
├── docs/
│   ├── Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf
│   ├── ARCHITECTURE.md        # §1–§12 code mapping & open Mainnet gaps
│   └── TOKENOMICS.md          # Supply cap, fees, bonds, §10 allocation table
├── invariants/                # Lean 4 draft specs (zero sorry/admit/axiom)
│   ├── lakefile.lean
│   ├── lean-toolchain
│   └── Mote/                  # Basic, PoolInvariant, TokenConservation, Vesting, BondWindow
├── kernel/                    # BLAKE3, stateless SLH-DSA, invariants, 5 checks, light client
├── prover/                    # Off-chain prover, cert compression, folding auction
├── da/                        # Systematic RS GF(256) erasure coding & DAS
├── consensus/                 # Bonds, economics, slashing, inclusion lists, FastPay, BFT
├── storage/                   # Atomic checksummed snapshot + pre-sign vote/FastPay logs
├── network/                   # Bounded v3 framing + allowlisted TCP handshake (prototype)
├── cli/                       # `mote` CLI: keygen, init, check, demo, simulate
├── testnet/genesis.json       # Canonical v0.3 genesis parameters & invariant digests
└── examples/pool_transition.json
```

## Quickstart

Requires only Rust (zero external crates.io dependencies):

```bash
# Run all unit tests
cargo test --workspace

# Run strict Clippy checks
cargo clippy --workspace --all-targets -- -D warnings

# Inspect genesis summary & Lean-source-bound invariant digests
cargo run -p mote-cli -- init

# Generate a stateless SLH-DSA (reduced research params) keypair
cargo run -p mote-cli -- keygen

# Execute a full end-to-end v0.3 cycle across all 7 crates
cargo run -p mote-cli -- demo

# Run slashing, LP-cap, and economic simulations
cargo run -p mote-cli -- simulate --attack equivocation
cargo run -p mote-cli -- simulate --attack inactivity
cargo run -p mote-cli -- simulate --attack lp-cap
cargo run -p mote-cli -- simulate --attack economic

# Static audit of a Lean 4 invariant (also runs `lake build` if Lean 4 is installed)
cargo run -p mote-cli -- check invariants/Mote/PoolInvariant.lean
```

## License

Apache-2.0 (see [`LICENSE`](LICENSE)).
