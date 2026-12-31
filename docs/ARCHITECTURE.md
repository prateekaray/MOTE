# Mote Protocol Architecture (`v0.2.0-testnet`)

> **Research Prototype Disclaimer:** Mote is an unaudited research prototype. See [`FORMAL_VERIFICATION_GAP.md`](FORMAL_VERIFICATION_GAP.md), [`PROOF_SYSTEM_MIGRATION.md`](PROOF_SYSTEM_MIGRATION.md), [`MULTI_OBJECT_TOKENS.md`](MULTI_OBJECT_TOKENS.md), [`OMISSION_PROOFS.md`](OMISSION_PROOFS.md), and [`KEY_ROTATION.md`](KEY_ROTATION.md) for known gaps and open proposals.

## 1. Design Goals vs. Current Prototype State

1. **No imperative VM on-chain:** State transitions are validated against declarative invariant predicates authored in Lean 4 (`invariants/Mote/*.lean`) and mirrored in `kernel/src/predicate.rs`. `InvariantId::digest()` (`MOTE:INV:V2`) hashes the actual `.lean` file bytes via `include_bytes!`. Mechanical equivalence between Lean 4 and Rust is **not** yet proven; `lake build` is not installed locally.
2. **State commitment & bounded storage (not yet recursive ~100 KB stateless):** Global state commits to a 32-byte BLAKE3 `StateRoot`. Because `prover/src/stark.rs` is a non-production toy STARK without recursive IVC, syncing nodes currently fetch recent blocks *with their transactions* (ring cap `64`) and replay them sequentially against `expected_prev`.
3. **Proof-of-Folding (PoF) consensus:** Owned/bilateral objects can use the 1-round causal fast-path; shared objects are proposed and finalized by a genesis validator committee (`FinalityEngine`) with leader-only canonical `BlockProof` finalization and replay-safe equivocation slashing.

## 2. Multi-Node Data Flow

```text
  [Lean 4 Invariant Specs]             [Client / Wallet]
  (MOTE:INV:V2 source-bound)           WOTS+/MSS PersistentSigner (0o600)
          │                                       │
          ▼                                       ▼
   InvariantId +                     POST /intent (v2 transition_hex)
   Predicate checks                  or /mote/intents/v1 gossip
          │                                       │
          └──────────────────┬────────────────────┘
                             ▼
             verify_and_stage_tx (shared path)
             (sig + owner + commitments + nullifier + epoch)
                             │
           ┌─────────────────┴─────────────────┐
           │                                   │
   Owned / Bilateral                    Shared Object
   (CausalFastPath)                     (Verified Mempool)
           │                                   │
           │                         Leader builds BlockMessage::Proposal
           │                         Committee validates & sends VoteMessage
           │                         Leader finalizes canonical BlockProof
           │                                   │
           │                         /mote/votes/v1 (PQ Votes & Equivocation)
           │                         /mote/blocks/v1 (Proposal / Finalized)
           │                                   │
           └─────────────────┬─────────────────┘
                             ▼
               MoteStore (MOTE_DB3 snapshot + WAL)
        StateRoot + recent blocks (cap 64) + nullifiers +
        witnesses + seen_equivocations + folder weights
                             │
           ┌─────────────────┴─────────────────┐
           ▼                                   ▼
    /mote/sync/v1                      HTTP/1.1 + CORS + /ws
 (Sequential replay sync)           (Status, Proof, Faucet, Events)
```

## 3. Core Crates

### 3.1 Minimal Verifier Kernel (`kernel/`)
- **`hash.rs`:** Pure-Rust BLAKE3 verified against official vectors, domain-separated digests, `StateObject::commitment()` binding `(id, owner, invariant_id, ownership, version, payload)`, and indexed sparse Merkle accumulator.
- **`pq_sig.rs`:** WOTS+ (`w = 16`, 67 chains) inside a Merkle Signature Scheme (MSS) with OS CSPRNG keygen, `sign_with_persist` (persists `next_leaf` **before** returning signature bytes), and `KeyRotationCert` (not yet wired into live chain state; see [`KEY_ROTATION.md`](KEY_ROTATION.md)).
- **`predicate.rs`:** Source-bound `InvariantId::digest()` (`MOTE:INV:V2` via `include_bytes!`), deterministic predicates for `TokenConservation`, `AmmConstantProduct` (exact `U256`/384-bit symmetric fee checks), and `LpCooldownBond` (1-epoch cooldown, `slash_amount > 0`, `active_bond`/`unbonding_amount` monotonicity), plus differential property tests.
- **`verifier.rs`:** Goldilocks field (`p = 2^64 - 2^32 + 1`), NTT/iNTT, BLAKE3 Fiat-Shamir `Transcript`, **non-production toy STARK verifier** (`16` queries, `4×` blowup — see [`PROOF_SYSTEM_MIGRATION.md`](PROOF_SYSTEM_MIGRATION.md)), v2 `verify_transition_with_context` (checks signature, owner/shared authorization, recomputed prior/next commitments, recomputed nullifier, `allow_lp_slash`, `expected_epoch`), and committee-verified `FoldedQuorumCert`.
- **`codec.rs`:** Version-checked (`v2`) bounds-checked little-endian binary `Encoder`/`Decoder` with deterministic fuzz coverage.

### 3.2 P2P Networking & Sequential Sync (`network/`)
- **Transport Protocol (`transport.rs`, `multiaddr.rs`):**
  - **Authenticated plaintext TCP** (`mote-p2p-pq-authed-plaintext-tcp-v2`). Traffic is **NOT encrypted**.
  - `TransportProto::QuicV1` is explicitly **rejected** by `start`, `dial`, and `sync_from_peer`. Use `/ip4/<ip>/tcp/<port>` or `/dns4/<host>/tcp/<port>`.
  - Default bind address is `127.0.0.1`.
- **v2 PQ Handshake (`CH_HANDSHAKE = 0`, `CH_HANDSHAKE_ACK`):**
  - 3-message mutual WOTS+/MSS handshake (`HANDSHAKE_VERSION = 2`, `MAX_HANDSHAKE_BYTES = 4096`) proving possession of ephemeral/identity keys and binding `peer_id = identity_pk.key_hash()`.
  - Pinned `/p2p/<id>` multiaddr suffixes are strictly verified; spoofed peer IDs are rejected.
  - Per-peer BLAKE3 keyed-MAC session keys authenticate subsequent gossip/sync frames (no confidentiality).
  - `MAX_CONNS_PER_IP = 16` via RAII `ConnGuard` + bounded `SeenCache` (`4,096` content IDs).
- **Canonical Gossip Topics (`messages.rs`):**
  - `/mote/intents/v1` — v2 `TransitionProof`s and causal nullifiers
  - `/mote/blocks/v1` — v2 `BlockMessage::Proposal` and `BlockMessage::Finalized` (`Box<BlockProof>`, `MAX_BLOCK_TXS = 64`)
  - `/mote/votes/v1` — v2 PQ `VoteMessage`s and `EquivocationEvidence` (omission slashing disabled)
- **Sequential Sync Protocol (`/mote/sync/v1`):**
  - Request: `SyncRequest` v2 (`chain_id`, `genesis_hash`, `from_height`)
  - Response: `SyncResponse` v2 (`blocks: Vec<(BlockProof, Vec<TransitionProof>)>`, `MAX_SYNC_BLOCKS = 64`)
  - Receivers verify every block sequentially with exact `expected_prev` height, parent proof hash, state root, QC committee signatures, and matching transaction counts.

### 3.3 Minimal Embedded Storage (`storage/`)
- **`state.db`:** Atomic temp-file + `sync_all()` + `rename()` snapshot with magic `MOTE_DB3`, schema version `3`, and trailing 32-byte BLAKE3 integrity checksum.
- **`wal.log`:** Append-only fsynced write-ahead log (`[len: u32][tag: u8][payload][blake3: 32]`), ignoring torn trailing records on crash recovery. Refuses symlinks (`O_NOFOLLOW`).
- **Tables:**
  - `Meta` (`chain_id`, `genesis_root`, `slot`, `epoch`, `state_root`, `total_txs`, `causal_txs`, `finality_ms`, `slash_events`)
  - `LatestBlockProof` and `RecentBlocks` (tag `9`, bounded cap `64`, storing `(BlockProof, Vec<TransitionProof>)` for sequential catch-up)
  - `RecentSlotSummaries` (bounded cap `64`)
  - `Nullifiers` (spent nullifiers enforced across blocks, restarts, fast and ordered paths)
  - `Witnesses` (local `StateObject` cache)
  - `Folders` (rolling `F_i` burned fees and `B_i` LP bond/cooldown state)
  - `SeenEquivocations` (tag `8`, `(height, folder_id)` set for replay-safe slashing)
  - `Faucet` (per-recipient rate-limit records)
- **`PersistentSigner` (`MOTE_KY1` v1):** `0o600` file opened with `O_NOFOLLOW`, atomic tmp+fsync+rename+dir fsync, drop zeroization, persisting `next_leaf` **before** releasing any signature.

### 3.4 HTTP/1.1, CORS, Faucet & WebSocket RPC (`rpc/`)
- Pure-Rust HTTP/1.1 + CORS + RFC 6455 WebSocket (`GET /ws`) behind `RpcHandler`.
- Per-IP DoS limits: `MAX_RPC_CONNS_PER_IP = 16`, `MAX_RPC_REQS_PER_IP_PER_SEC = 32` (bounded 1,024-IP table, clean HTTP `429` drain before close).
- `POST /intent` validates a serialized v2 `transition_hex` through the same `verify_and_stage_tx` path used by P2P gossip and block validation.
- `POST /bond` returns `501 Not Implemented` (`"bonding requires a locked owned asset"`).
- Deterministic fuzz tests cover `codec`, `network`, `rpc`, and `wasm` JSON/wire parsers.

## 4. Production Upgrade Path

1. Replace plaintext MACed TCP with an authenticated **encrypted** transport (`libp2p` QUIC + Noise + Yamux).
2. Migrate off the toy STARK backend ([`PROOF_SYSTEM_MIGRATION.md`](PROOF_SYSTEM_MIGRATION.md)).
3. Implement multi-object tokens & atomic AMM swaps ([`MULTI_OBJECT_TOKENS.md`](MULTI_OBJECT_TOKENS.md)).
4. Implement provable omission fraud proofs ([`OMISSION_PROOFS.md`](OMISSION_PROOFS.md)) and live `KeyRotationCert` rotation ([`KEY_ROTATION.md`](KEY_ROTATION.md)).
5. Machine-check Lean 4 specs in CI and prove Lean↔Rust equivalence ([`FORMAL_VERIFICATION_GAP.md`](FORMAL_VERIFICATION_GAP.md)).
