# Mote Protocol Architecture (`v0.2.0-testnet`)

## 1. Design Goals

Mote is a **post-quantum, stateless, invariant-first** Layer-1 protocol designed around three constraints:

1. **No imperative VM on-chain:** State transitions are validated strictly against declarative invariants authored in Lean 4 and mirrored in the minimal Rust verifier kernel.
2. **Sub-100 KB full-node verification footprint:** Nodes store only a 32-byte `StateRoot`, the active validator set summary, minimal nullifier/bond tables, and the latest constant-size `BlockProof`.
3. **Resilient Proof-of-Folding (PoF) consensus:** Owned and bilateral objects avoid global ordering entirely; shared objects are finalized in one round with post-quantum quorum certificates and Sybil-neutral economic weighting.

## 2. High-Level Multi-Node Data Flow

```text
  [Lean 4 Invariant]                [User / AI Agent / RPC Client]
  (0 sorryAx axioms)                holds StateObject + MerkleWitness
          │                                       │
          ▼                                       ▼
   InvariantId +                     POST /intent  or  mote prove
   Algebraic Predicate               (WOTS+/MSS Sign + STARK Prove)
          │                                       │
          └──────────────────┬────────────────────┘
                             ▼
                /mote/intents/v1 (GossipSub)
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
           │                         /mote/votes/v1 (PQ Votes & Slashing)
           │                         /mote/blocks/v1 (Folded BlockProof)
           │                                   │
           └─────────────────┬─────────────────┘
                             ▼
                MoteStore (WAL + state.db)
             32-byte StateRoot + ~1 KB Tip Proof
                             │
           ┌─────────────────┴─────────────────┐
           ▼                                   ▼
    /mote/sync/v1                      HTTP/1.1 + CORS + /ws
 (Stateless Light Sync)           (Status, Proof, Faucet, Events)
```

## 3. Core Crates

### 3.1 Minimal Verifier Kernel (`kernel/`)
- **`hash.rs`:** Pure-Rust BLAKE3 verified against official test vectors, domain-separated digests (`MOTE:OBJ:V1`, `MOTE:LEAF:V1`, `MOTE:NODE:V1`, `MOTE:NULL:V1`, `MOTE:TX:V1`, `MOTE:BLK:V1`, etc.), and indexed sparse Merkle accumulator (`2^16` default devnet, up to `2^32`).
- **`pq_sig.rs`:** WOTS+ (`w = 16`, 67 chains, Winternitz checksum) wrapped in a Merkle Signature Scheme (MSS) with monotonic leaf tracking. Raw signatures stay off-chain; only their 32-byte commitment enters STARK traces.
- **`predicate.rs`:** Deterministic predicates matching `invariants/Mote/*.lean` (`TokenConservation`, `AmmConstantProduct` with exact `U256` math, and `LpCooldownBond` enforcing 1-epoch cooldown).
- **`verifier.rs`:** Goldilocks prime field (`p = 2^64 - 2^32 + 1`), NTT/iNTT, BLAKE3 Fiat-Shamir `Transcript`, DEEP-ALI STARK/FRI verifier (`verify_stark_proof`), modular `ProofBackend` trait, `FoldedQuorumCert`, and `BlockProof`.
- **`codec.rs`:** Canonical, bounds-checked little-endian binary `Encoder`/`Decoder` shared across `network/` and `storage/`.

### 3.2 P2P Networking & Stateless Sync (`network/`)
- **Multiaddr Support (`multiaddr.rs`):** Parses and formats `/ip4/<ip>/udp/<port>/quic-v1`, `/ip4/<ip>/tcp/<port>`, `/dns4/<host>/udp/<port>/quic-v1`, `/dns4/<host>/tcp/<port>`, and optional `/p2p/<id>`.
- **Canonical GossipSub Topics (`messages.rs`):**
  - `/mote/intents/v1` — Proof-Carrying State Transitions, causal nullifier announcements, and pending high-fee intents
  - `/mote/blocks/v1` — Folded `BlockProof` envelopes, slot/epoch metadata, and finality latency
  - `/mote/votes/v1` — Individual PQ votes, aggregated `FoldedQuorumCert`s, `EquivocationEvidence`, and `OmissionFraudProof`s
- **Stateless Sync Protocol (`/mote/sync/v1`):**
  - Request: `SyncRequest { chain_id, genesis_hash }`
  - Response: `SyncResponse { chain_id, genesis_root, slot, epoch, state_root, latest_block_proof, peer_count, finality_ms }`
  - Light nodes cryptographically verify `latest_block_proof` against `genesis_hash` immediately upon receipt.
- **Session Framing & Backend (`transport.rs`):**
  - Multiplexed channel IDs (`CH_HANDSHAKE = 0`, `CH_GOSSIP = 1`, `CH_SYNC_REQ = 2`, `CH_SYNC_RESP = 3`).
  - Mutual `chain_id` verification and ephemeral nonce handshake deriving a per-peer 32-byte BLAKE3 keyed-MAC session key authenticating every gossip frame.
  - Bounded `SeenCache` (`4,096` message IDs) prevents gossip loops/storms across the mesh.
  - Optional UDP discovery beacon advertises `MOTE_BEACON|<chain_id>|<multiaddr>` on local subnets.
  - Abstracted via `TransportBackend` so `libp2p` (QUIC + Noise + Yamux + GossipSub + Kademlia/mDNS) can drop in directly when external crates are enabled.

### 3.3 Minimal Embedded Storage (`storage/`)
Designed around `StorageBackend` (mirroring `redb` table semantics for drop-in upgrade):
- **`state.db`:** Atomic temp-file + `sync_all()` + `rename()` snapshot with magic header `MOTE_DB2`, schema version `2`, and trailing 32-byte BLAKE3 integrity checksum.
- **`wal.log`:** Append-only fsynced write-ahead log (`[len: u32][tag: u8][payload][blake3: 32]`). Torn or corrupted trailing records from a sudden crash are cleanly ignored during recovery.
- **Minimal Stateless Tables:**
  - `Meta`: `chain_id`, `genesis_root`, `slot`, `epoch`, `state_root`, `total_txs`, `causal_txs`, `finality_ms`, `slash_events`
  - `LatestBlockProof`: single constant-size `BlockProof`
  - `RecentSlotSummaries`: bounded ring buffer (`MAX_RETAINED_SUMMARIES = 64`) serving `GET /proof/:slot` without unbounded history growth
  - `Nullifiers`: spent causal `Nullifier` set
  - `Witnesses`: local client `StateObject` cache
  - `Folders`: rolling 90-day `F_i` burned fees and active `B_i` LP bond/cooldown state
  - `Faucet`: per-recipient testnet balance and cooldown timestamp

### 3.4 HTTP/1.1, CORS, Faucet & WebSocket RPC (`rpc/`)
- Built around `RpcHandler` (drop-in ready for `axum` when external crates are enabled).
- Full CORS headers (`Access-Control-Allow-Origin: *`, `OPTIONS` preflight).
- Verbatim pure-Rust **SHA-1** (RFC 3174) + **Base64** (RFC 4648) + **RFC 6455 WebSocket** upgrade (`GET /ws`) verified against the official RFC 6455 `Sec-WebSocket-Accept` vector.
- `WsHub` pushes real-time JSON events (`connected`, `slot_finalized`, `proof_verified`, `faucet_grant`, `bond_updated`, `slashing_event`) to all connected clients, pruning disconnected sockets automatically.

## 4. `v0.2.0-testnet` Offline Stack & Mainnet Roadmap

1. **Zero-dependency transport/storage/RPC:** Because `crates.io` is blocked in offline sandbox builds, `network/`, `storage/`, and `rpc/` ship real pure-Rust socket, WAL/snapshot, and HTTP/WS implementations behind modular traits (`TransportBackend`, `StorageBackend`, `RpcHandler`, `ProofBackend`).
2. **In-circuit hashing & recursion:** Production builds upgrade `HashStarkBackend` to full Plonky3/Binius recursive IVC with arithmetized in-circuit PQ signature verification and mobile NPU acceleration.
3. **Formal verification & audit:** Full equivalence proofs between Lean 4 specs and the Rust verifier kernel plus external cryptographic security audits precede mainnet.
