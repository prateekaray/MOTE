# Mote

**Invariants are Law.** · **`v0.2.0-testnet` (`mote-testnet-0`)**

> **WARNING — INSECURE RESEARCH CODE:** This repository is an **insecure, unaudited research prototype**. Do **not** expose it to untrusted networks, do **not** run it with real keys, and do **not** use real funds. Known unfixed security defects include deterministic string-derived keys, unpersisted OTS leaf indices, unverified quorum certificates and transaction signatures, unauthenticated P2P framing (labeled `quic-v1` over TCP), and a non-production toy STARK with low query security. RPC and P2P default to `127.0.0.1`, and `/intent` and `/bond` are disabled (`501`) pending authentication.

> **Note:** The hosted web app ([mote-fawn.vercel.app](https://mote-fawn.vercel.app)) is the **browser demo / interactive testnet client** (`web/` + `mote-wasm`). For the native Rust node, see [github.com/prateekaray/mote-node](https://github.com/prateekaray/mote-node).

Mote is an experimental blockchain protocol prototype exploring declarative **Lean 4 invariants** in place of an on-chain VM, off-chain proof-carrying transitions, and Proof-of-Folding consensus.

> **Release Status:** `v0.2.0-testnet` (**Testnet-0**). Insecure research code under active remediation. Do not use in production or with real funds.

## Why Mote?

- **Zero-Exploit Contracts (No Bytecode):** On-chain contracts are concise declarative Lean 4 invariants compiled into deterministic algebraic verifier predicates (`TokenConservation`, `AmmConstantProduct`, `LpCooldownBond`). Zero `sorryAx` axioms.
- **Liquid, Ephemeral Logic:** Users and AI agents compute bespoke swaps, routing paths, and financial transitions off-chain and settle by attaching a hash-based STARK proof.
- **Stateless ~100 KB Full Nodes:** Global state is a single 32-byte BLAKE3 Merkle accumulator root (`StateRoot`). Blocks fold transitions into a constant-size `BlockProof` (~1.07 KB tip envelope / ~21 KB incl. all 16 FRI query openings).
- **100% Post-Quantum from Block 0:** Zero elliptic curves in consensus. Pure-Rust BLAKE3, WOTS+/MSS hash-based signatures, and Goldilocks DEEP-ALI STARK/FRI proofs.
- **Proof-of-Folding (PoF) Consensus:**
  - Owned/bilateral objects bypass global consensus via 1-round causal broadcast with cryptographic nullifiers.
  - Shared objects are ordered by Folders weighted by `W_i = min(B_i, κ · F_i)` (`κ = 70`), with **0% dead capital** and **0% net inflation** (`70%` burned to `F_i`, `20%` LP security tip, `10%` Folder tip).
  - Automated slashing covers **equivocation** (`min(1, 3p) · B_i`, `F_i = 0`), **censorship omission fraud proofs** (`5% B_i`, `F_i / 2`), and **liveness faults** (`4x` `F_i` decay, `0.1% B_i`/epoch leak).

## Kernel-Level Outflow Circuit Breaker ("Blast Door")

[`invariants/OutflowCircuitBreaker.lean`](invariants/OutflowCircuitBreaker.lean) is a standalone pure Lean 4 invariant (`Mote.CircuitBreaker`) designed to cap atomic flash-loan drains without any on-chain VM bytecode or floating-point math:

- **Epoch Blast Door (`OutflowCircuitBreaker`):** Enforces via integer cross-multiplication (`nextReserve * 10000 ≥ epochStartReserve * (10000 - maxDrainBps)`) that `maxDrainBps ≤ 10000`, `nextReserve > 0`, and net drain never exceeds the epoch cap (e.g., `500` bps = 5%).
- **Exit Escrow Trigger (`RequiresExitEscrow`):** Flags single-slot withdrawals strictly exceeding a slot anomaly threshold (default `200` bps = 2% of `epochStartReserve`).
- **Machine-Checked Proofs (zero `sorry`):** Proves `no_full_drain` (`nextReserve * 100 ≥ epochStartReserve * 95` at `maxDrainBps = 500`), `safe_inflow_always_allowed` (deposits never trip the breaker), and kernel-checked `decide` unit tests rejecting a 10% drain while passing a 3% swap.

## Live Browser Testnet (Testnet-0)

Run Mote directly in any phone or desktop browser with **zero VPS and zero backend servers**:

- **Live Deployment:** https://mote-fawn.vercel.app
- **What Runs in Your Browser (`web/` + `mote-wasm`):**
  - Pure-Rust `mote_wasm_bg.wasm` (**324 KB**, compiled from `kernel/`, `prover/`, and `consensus/` with zero external crates)
  - Post-quantum WOTS+/MSS wallet creation (`mote1...`), real Goldilocks STARK/FRI proving, and genesis-to-tip `BlockProof` verification in milliseconds
  - Serverless browser-to-browser P2P mesh via **Trystero (Nostr + WebRTC DataChannels)** on room `mote-testnet-0-mesh` (`intent`, `block`, `sync`), with automatic solo-folding fallback behind strict carrier NAT
  - Institutional monochrome mobile UI (`Fold`, `State`, `Weight`, `Peers`), high-DPI latency trace, tap-to-inspect Proof Drawer, Testnet Faucet, and Causal Transfer broadcaster
- **Local Preview:**
  ```bash
  python3 -m http.server 8080 --directory web
  # Open http://localhost:8080
  ```
- **Scope Note:** Browser WASM handles lightweight verification, wallet signing, and serverless P2P demos. Mainnet 24/7 liveness, persistent validator committees, and heavy GPU folding run on the native Rust `mote` node binary below.

## Join Testnet-0 (2 Minutes)

### Option A: 1-Command Onboarding Script (Native Rust, Zero External Crates)
```bash
./scripts/join-testnet.sh --light \
  --bootnodes /ip4/127.0.0.1/udp/9000/quic-v1 \
  --rpc-port 8549
```

### Option B: Native `cargo` CLI
```bash
# Start a Folder node with persistent storage + CORS-enabled RPC/WS
cargo run --release --bin mote -- node \
  --genesis testnet/genesis.json \
  --listen /ip4/0.0.0.0/udp/9000/quic-v1 \
  --rpc-port 8545 \
  --data-dir .mote/folder-1

# Join mid-chain as a stateless light node (syncs via /mote/sync/v1)
cargo run --release --bin mote -- node \
  --light \
  --bootnodes /ip4/127.0.0.1/udp/9000/quic-v1 \
  --rpc-port 8546 \
  --data-dir .mote/light

# Request testnet tMOTE + mock tMOTE/tUSDC LP bond tokens (rate-limited)
cargo run --release --bin mote -- faucet \
  --rpc http://127.0.0.1:8545 \
  --to 0xYourPqPubKeyHash

# Opt mock liquidity into a 1-epoch cooldown LP bond
cargo run --release --bin mote -- bond \
  --amount 5000 \
  --pool tMOTE-tUSDC \
  --rpc http://127.0.0.1:8545

# Inspect live status & latest proof summary
curl -s http://127.0.0.1:8545/status
curl -s http://127.0.0.1:8545/proof/1
```

## 5-Node Local Adversarial Devnet

```bash
# 1. Start the 3 honest Folders + stateless light node
docker compose -f docker-compose.testnet.yml up --build

# 2. Trigger live P2P equivocation double-signing & correlated slashing
docker compose -f docker-compose.testnet.yml --profile chaos up --build

# 3. Trigger live P2P Omission Fraud Proof censorship slashing (5% B_i, F_i / 2)
docker compose -f docker-compose.testnet.yml --profile censorship up --build
```

Monitor real-time slots, verified proofs, finality latency, and slashing events over WebSocket at `ws://127.0.0.1:8545/ws`. See [`docs/TESTNET.md`](docs/TESTNET.md) for the full operator guide.

## Testnet-0 vs. Mainnet Readiness

| Component | Testnet-0 (`v0.2.0-testnet`) Status | Remaining for Mainnet |
| :--- | :--- | :--- |
| **Lean 4 Invariants** | Pure Lean 4 core specs & proofs (zero `sorryAx`), static audit in `mote check` | Automated CI Lean kernel build + full standard library (lending, auctions, DAO) |
| **Verifier Kernel** | Minimal zero-`unsafe` pure-Rust kernel (BLAKE3, WOTS+/MSS, U256 predicates, Goldilocks STARK/FRI verifier) | Formal equivalence verification of Rust kernel against Lean 4 specs |
| **STARK Prover & Folding** | Self-contained Goldilocks DEEP-ALI STARK/FRI behind `ProofBackend` trait | Full Plonky3 / Binius recursive IVC with in-circuit PQ hash verification & mobile NPU tuning |
| **P2P Networking** | Live multi-node OS socket mesh, BLAKE3 MAC session framing, `/mote/intents/v1`, `/mote/blocks/v1`, `/mote/votes/v1`, `/mote/sync/v1`, multiaddr parser, UDP discovery beacon | Swap in `libp2p` QUIC + Noise + Yamux + GossipSub + Kademlia/mDNS crate stack |
| **Embedded Persistence** | Crash-safe append-only BLAKE3 WAL + atomic `state.db` snapshots (`StorageBackend` trait) | Optional `redb` backend swap, external snapshot pinning & pruning benchmarks |
| **RPC, WebSocket & Faucet** | Pure-Rust HTTP/1.1 + CORS + RFC 6455 WebSocket + rate-limited `/faucet` & `/bond` | Optional `axum` backend swap, TLS termination, explorer UI, public DNS bootnodes |
| **Automated Slashing** | Live P2P equivocation & Omission Fraud Proof slashing verified across sockets | Multi-epoch liveness simulation, economic incentive audit, bug bounty |

## Repository Layout

```text
mote/
├── Cargo.toml                  # Zero-dependency Rust workspace manifest (v0.2.0-testnet)
├── Dockerfile                  # Multi-stage lean runtime image for Testnet-0 nodes
├── docker-compose.testnet.yml  # 5-node adversarial local devnet (3 Folders, light, chaos profiles)
├── testnet/
│   └── genesis.json            # Canonical mote-testnet-0 genesis root, kappa, invariants & bootnodes
├── scripts/
│   └── join-testnet.sh         # 1-command external node onboarding script
├── invariants/                 # Pure Lean 4 core invariants & proofs (zero sorryAx)
│   ├── OutflowCircuitBreaker.lean # Standalone Blast Door outflow circuit breaker & theorems
│   └── Mote/                   # Basic, TokenConservation, AmmConstantProduct, LpCooldownBond
├── kernel/                     # Minimal PQ verifier kernel (BLAKE3, WOTS+/MSS, predicates, STARK/FRI verifier, codec)
├── prover/                     # Client-side witness store, Goldilocks STARK/FRI prover, batch folder
├── consensus/                  # Proof-of-Folding (PoF), causal fast-path, weights, slashing, 1-round PQ finality
├── network/                    # P2P gossip mesh, multiaddr parser, authenticated framing & /mote/sync/v1
├── storage/                    # Crash-safe embedded stateless persistence (WAL + atomic BLAKE3 snapshots)
├── rpc/                        # HTTP/1.1 JSON-RPC, CORS, rate-limited faucet & RFC 6455 WebSocket server
├── cli/                        # `mote` CLI (init, check, prove, fold, node, faucet, bond, simulate-attack)
├── wasm/                       # Pure-Rust `mote-wasm` cdylib compiled to wasm32-unknown-unknown
├── web/                        # Serverless browser-to-browser Testnet-0 client (`index.html`, `p2p.js`, `pkg/`)
├── vercel.json                 # Static Vercel deployment config (`outputDirectory: "web"`, WASM MIME headers)
├── examples/                   # Sample AMM swap and token transfer witness JSON files
└── docs/
    ├── TESTNET.md              # Testnet-0 operator & chaos-testing guide
    ├── ARCHITECTURE.md         # Protocol, P2P, storage & RPC/WS architecture
    └── TOKENOMICS.md           # Slashing math, Testnet-0 faucet limits & Ethereum PoS comparison
```

## Offline Zero-Dependency Design Note

In restricted/offline environments without `crates.io` access, the entire `v0.2.0-testnet` workspace compiles and passes every unit and live multi-node integration test using **pure Rust `std` only** (zero external crates, zero `unsafe` code). Production crates (`libp2p`, `redb`, `axum`, `plonky3`) map cleanly onto our modular traits: `TransportBackend`, `StorageBackend`, `RpcHandler`, and `ProofBackend`.

## License

Dual-licensed under **MIT** and **Apache-2.0**.
