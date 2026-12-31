# Mote

**Invariants are Law.** · **`v0.2.0-testnet` (`mote-testnet-0`)**

> **WARNING — INSECURE RESEARCH CODE:** This repository is an **insecure, unaudited research prototype**. Do **not** expose it to untrusted networks, do **not** run it with real keys, and do **not** use real funds.
>
> **Known unfixed / proposal-only limitations:**
> - **Toy STARK prover:** `prover/src/stark.rs` uses 16 queries / 4× blowup and does **not** prove signatures, hashing, Merkle updates, full invariants, or prior proofs ([`docs/PROOF_SYSTEM_MIGRATION.md`](docs/PROOF_SYSTEM_MIGRATION.md)).
> - **Plaintext P2P transport:** The v2 TCP transport authenticates peers with a WOTS+/MSS handshake and BLAKE3 MACs, but traffic is **NOT encrypted** (no Noise/TLS/QUIC).
> - **Single-object tokens & unlinked AMM:** Token transfers operate inside one object and AMM swaps do not yet debit/credit user balances atomically ([`docs/MULTI_OBJECT_TOKENS.md`](docs/MULTI_OBJECT_TOKENS.md)).
> - **Disabled endpoints/features:** `POST /bond` returns `501 Not Implemented` pending locked-asset bonding; live omission/censorship slashing is disabled pending provable receipt/timing ([`docs/OMISSION_PROOFS.md`](docs/OMISSION_PROOFS.md)); on-chain `KeyRotationCert` submission is not yet wired ([`docs/KEY_ROTATION.md`](docs/KEY_ROTATION.md)).
> - **Lean 4 not machine-checked locally:** `lean`/`lake`/`elan` are not installed in this environment, so `lake build` was **not** run and Rust↔Lean equivalence is unproven ([`docs/FORMAL_VERIFICATION_GAP.md`](docs/FORMAL_VERIFICATION_GAP.md)).
> - RPC and P2P default to `127.0.0.1` (including Docker).

> **Note:** The hosted web app ([mote-fawn.vercel.app](https://mote-fawn.vercel.app)) is a **browser demo / interactive sandbox client** (`web/` + `mote-wasm`) using demo committee keys. For the native Rust node, see [github.com/prateekaray/mote-node](https://github.com/prateekaray/mote-node).

Mote is an experimental blockchain protocol prototype exploring declarative **Lean 4 invariant specs** in place of an on-chain VM, client-side proof-carrying transitions, and Proof-of-Folding consensus.

## Current Architecture Summary

- **Declarative Invariants (`invariants/`):** `TokenConservation`, `AmmConstantProduct`, and `LpCooldownBond` are specified in Lean 4 with authorization and conservation preconditions. `InvariantId::digest()` (`MOTE:INV:V2`) hashes the actual `.lean` source file bytes via `include_bytes!`. Because `lake` is unavailable locally, `mote check` performs only static lexical scanning — run `cd invariants && lake build --wfail` in CI to machine-check theorems.
- **State Model & Verification Kernel (`kernel/`):** Zero-`unsafe` pure-Rust kernel using BLAKE3 (32-byte digests), stateful WOTS+/MSS hash-based signatures (`PersistentSigner` persists `next_leaf` before releasing a signature), `U256`/384-bit predicate checks with differential tests, v2 `TransitionProof` signature/owner/commitment/nullifier/epoch checks, and committee-verified `FoldedQuorumCert`s.
- **Multi-Process Consensus (`consensus/`, `network/`, `storage/`):** 3+ separate OS processes with independent random keys (`mote keygen --out <path>`) reach identical state via leader-finalized v2 `BlockProof` proposals/votes, persist state/witnesses/nullifiers/equivocations in `MOTE_DB3` (atomic snapshot + fsynced WAL), survive restarts without OTS leaf reuse, and catch up sequentially over `/mote/sync/v1` with exact parent linkage.
- **Not Yet Stateless ~100 KB / Recursive:** Although global state is committed to a 32-byte `StateRoot`, nodes currently retain recent blocks with transactions (bounded ring buffer of 64) and replay transactions on sync because the STARK backend does not yet provide recursive genesis-to-tip IVC proofs.
- **Proof-of-Folding Economics:**
  - `W_i = min(B_i, κ · F_i)` (`κ = 70`), with fee splits `70%` burned to `F_i` (from real `tx.fee` values paid in finalized blocks), `20%` LP security tip, `10%` Folder execution tip.
  - Automated **equivocation slashing** (`min(1, 3p) · B_i`, `F_i = 0`) is live and persisted across restarts (replay-safe).
  - **Omission/censorship slashing** is **disabled** in live consensus pending provable receipt and timing ([`docs/OMISSION_PROOFS.md`](docs/OMISSION_PROOFS.md)).
  - **Liveness fault** math (`4×` `F_i` decay, `0.1% B_i`/epoch leak) exists in `consensus/src/slashing.rs` unit tests/simulations only.

## Kernel-Level Outflow Circuit Breaker ("Blast Door")

[`invariants/OutflowCircuitBreaker.lean`](invariants/OutflowCircuitBreaker.lean) is a standalone pure Lean 4 invariant (`Mote.CircuitBreaker`) designed to cap atomic flash-loan drains using integer cross-multiplication (`nextReserve * 10000 ≥ epochStartReserve * (10000 - maxDrainBps)`), an exit-escrow trigger (`RequiresExitEscrow`), and theorems `no_full_drain` and `safe_inflow_always_allowed`. Run `cd invariants && lake build --wfail` in CI to verify with Lean 4.

## Browser Demo Sandbox (`web/` + `mote-wasm`)

- **Live Deployment:** https://mote-fawn.vercel.app
- **What Runs in Your Browser:** Pure-Rust `mote_wasm_bg.wasm` (compiled to `wasm32-unknown-unknown` with zero external crates), ephemeral in-memory WOTS+/MSS wallet creation (`seed_hex` is never persisted to `localStorage`), client-side transition proving/checking against the toy STARK backend, and an optional browser-to-browser mesh via **Trystero (Nostr + WebRTC DataChannels)** on room `mote-testnet-0-mesh` (with solo fallback).
- **Important:** `verify_genesis_to_tip` inside `mote-wasm` verifies against hardcoded **demo sandbox** committee keys (`"demo_sandbox": true`) and is **not** connected to the native multi-process validator network.
- **Local Preview:**
  ```bash
  python3 -m http.server 8080 --directory web
  # Open http://localhost:8080
  ```

## Local Multi-Node Quickstart (Native Rust, Zero External Crates)

```bash
# 1. Generate a random OS-CSPRNG persistent MSS validator key (0o600)
cargo run --release --bin mote -- keygen --out .mote/folder-1.key

# 2. Export canonical genesis (add validator public keys & weights before live consensus)
cargo run --release --bin mote -- genesis-export --out testnet/genesis.json

# 3. Start a Folder node (defaults bind strictly to 127.0.0.1 over authenticated plaintext TCP)
cargo run --release --bin mote -- node \
  --genesis testnet/genesis.json \
  --key-file .mote/folder-1.key \
  --listen /ip4/127.0.0.1/tcp/9000 \
  --rpc-host 127.0.0.1 \
  --rpc-port 8545 \
  --data-dir .mote/folder-1

# 4. Join as a syncing node (sequentially verifies recent blocks via /mote/sync/v1)
cargo run --release --bin mote -- node \
  --light \
  --genesis testnet/genesis.json \
  --bootnodes /ip4/127.0.0.1/tcp/9000 \
  --rpc-port 8546 \
  --data-dir .mote/light

# 5. Inspect live status & proof summary
curl -s http://127.0.0.1:8545/status
curl -s http://127.0.0.1:8545/proof/1

# Note: POST /intent requires a signed v2 transition_hex (unsigned sender strings return 400).
# Note: POST /bond returns 501 Not Implemented until locked-asset bonding is implemented.
```

See [`docs/TESTNET.md`](docs/TESTNET.md) for the full operator guide and [`scripts/join-testnet.sh`](scripts/join-testnet.sh) for scripted onboarding.

## Local Docker Compose

```bash
# Builds and binds localhost-only by default
docker compose -f docker-compose.testnet.yml up --build

# Optional chaos equivocation profile (requires operator-provisioned validator key in genesis)
docker compose -f docker-compose.testnet.yml --profile chaos up --build
```

> Note: The `censorship` profile / `--chaos-censor` flag does **not** slash on omission while [`docs/OMISSION_PROOFS.md`](docs/OMISSION_PROOFS.md) remains unimplemented.

## Testnet-0 vs. Mainnet Readiness

| Component | Current Status (`v0.2.0-testnet`) | Remaining for Mainnet |
| :--- | :--- | :--- |
| **Lean 4 Invariants** | Pure Lean 4 core specs with auth/conservation preconditions; `MOTE:INV:V2` source-bound digests; static lexical scan in `mote check` | CI `lake build --wfail` + `#print axioms`; mechanical Lean↔Rust equivalence proof ([`FORMAL_VERIFICATION_GAP.md`](docs/FORMAL_VERIFICATION_GAP.md)) |
| **Verifier Kernel** | Zero-`unsafe` pure-Rust kernel: BLAKE3, WOTS+/MSS, `U256`/384-bit predicates + differential tests, v2 `TransitionProof` auth/binding/nullifier/epoch checks, committee-verified QC | Formal audit; multi-object token & AMM model ([`MULTI_OBJECT_TOKENS.md`](docs/MULTI_OBJECT_TOKENS.md)); live `KeyRotationCert` wiring ([`KEY_ROTATION.md`](docs/KEY_ROTATION.md)) |
| **STARK Prover & Folding** | Non-production toy STARK (16 queries, 4× blowup) behind `ProofBackend` trait | Audited proof system (e.g., Plonky3 / Binius) with real recursive IVC and in-circuit hashing/signatures ([`PROOF_SYSTEM_MIGRATION.md`](docs/PROOF_SYSTEM_MIGRATION.md)) |
| **P2P Networking** | Multi-process TCP mesh, v2 PQ WOTS+/MSS handshake (`peer_id = key_hash()`), BLAKE3 MAC framing (**plaintext, NOT encrypted**), per-IP conn limits (`16`), `/mote/sync/v1` sequential replay sync; `quic-v1` labels rejected | Authenticated **encrypted** transport (e.g., `libp2p` QUIC + Noise + Yamux + GossipSub + Kademlia/mDNS) |
| **Embedded Persistence** | Crash-safe `MOTE_DB3` snapshot + fsynced WAL, `PersistentSigner` (`MOTE_KY1`, `0o600`, persist-before-release leaf index), persisted `seen_equivocations` & recent blocks (cap `64`) | Optional `redb` backend swap, external snapshot pinning, pruning benchmarks |
| **RPC, WebSocket & Faucet** | Pure-Rust HTTP/1.1 + CORS + RFC 6455 `/ws`, per-IP conn (`16`) & rate (`32 req/s`) limits, authenticated v2 `POST /intent`, `POST /bond` disabled (`501`), rate-limited `/faucet` | Optional `axum` swap, TLS termination, explorer UI, real locked-asset bonding |
| **Automated Slashing** | Replay-safe persisted equivocation slashing across restarts; omission slashing **disabled** | Provable omission receipt/timing ([`OMISSION_PROOFS.md`](docs/OMISSION_PROOFS.md)), multi-epoch liveness enforcement, economic audit |

## Repository Layout

```text
mote/
├── Cargo.toml                  # Zero-dependency Rust workspace manifest (v0.2.0-testnet)
├── Dockerfile                  # Multi-stage build (copies invariants/ before cargo build)
├── docker-compose.testnet.yml  # Localhost-bound Docker devnet compose file
├── testnet/
│   └── genesis.json            # Canonical mote-testnet-0 genesis root, kappa & MOTE:INV:V2 digests
├── scripts/
│   └── join-testnet.sh         # Local node onboarding helper script
├── invariants/                 # Lean 4 invariant specs (not built locally; run lake in CI)
│   ├── OutflowCircuitBreaker.lean
│   └── Mote/                   # Basic, TokenConservation, AmmConstantProduct, LpCooldownBond
├── kernel/                     # Minimal PQ verifier kernel (BLAKE3, WOTS+/MSS, predicates, codec)
├── prover/                     # Client-side witness store, toy STARK backend, batch folder
├── consensus/                  # PoF weights, causal fast-path, slashing math, FinalityEngine
├── network/                    # Authenticated plaintext TCP mesh, v2 PQ handshake & /mote/sync/v1
├── storage/                    # MOTE_DB3 WAL/snapshot store & MOTE_KY1 PersistentSigner
├── rpc/                        # HTTP/1.1 JSON-RPC, CORS, rate limits, /faucet & RFC 6455 /ws
├── cli/                        # `mote` CLI + multi_process.rs 3-node convergence/restart test
├── wasm/                       # Pure-Rust `mote-wasm` demo sandbox compiled to wasm32
├── web/                        # Browser demo UI (`index.html`, `app.js`, `p2p.js`, `pkg/`)
├── vercel.json                 # Static Vercel config (`outputDirectory: "web"`, WASM headers)
└── docs/
    ├── TESTNET.md                  # Operator & troubleshooting guide
    ├── ARCHITECTURE.md             # Protocol, v2 PQ TCP, MOTE_DB3 & RPC/WS architecture
    ├── TOKENOMICS.md               # PoF weights, fee splits, slashing status & limitations
    ├── FORMAL_VERIFICATION_GAP.md  # Lean 4 vs. Rust gap analysis & MOTE:INV:V2 binding
    ├── KEY_ROTATION.md             # MSS leaf persistence & proposed KeyRotationCert policy
    ├── MULTI_OBJECT_TOKENS.md      # Proposal: multi-object transfers & atomic AMM swaps
    ├── OMISSION_PROOFS.md          # Proposal: provable omission/censorship fraud proofs
    └── PROOF_SYSTEM_MIGRATION.md   # Proposal: migrating off the toy STARK backend
```

## Offline Zero-Dependency Note

Because `crates.io` is unavailable in this environment, the workspace compiles and runs using **pure Rust `std` only** (zero external crates, zero `unsafe` in `mote-kernel`). Production upgrades (`libp2p`, `redb`, `axum`, audited STARK crates) require network access and approval before adding dependencies.

## License

Dual-licensed under **MIT** and **Apache-2.0**.
