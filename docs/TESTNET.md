# Mote Testnet-0 (`mote-testnet-0`) Operator Guide

> **WARNING — INSECURE RESEARCH CODE:** Do not expose nodes to untrusted networks, do not use real keys, and do not use real funds. P2P uses **authenticated plaintext TCP** (MACed with a v2 PQ WOTS+/MSS handshake, **NOT encrypted**).

## 1. Requirements & Ports

| Resource | Syncing / Light Node | Folder Node |
| :--- | :--- | :--- |
| **CPU** | 1 vCPU | 2+ vCPU |
| **RAM** | 64 MB | 256 MB |
| **Disk** | < 10 MB (`MOTE_DB3` snapshot + WAL) | < 50 MB (bounded ring of 64 blocks + WAL) |
| **P2P Port** | Outbound TCP | **TCP `9000`** (`/ip4/127.0.0.1/tcp/9000` default; `quic-v1` is rejected) |
| **RPC / WS Port** | Optional TCP `8546` | **TCP `8545`** (`127.0.0.1` default) |

## 2. Keys & Canonical Genesis (`testnet/genesis.json`)

Node runtimes contain **zero** hardcoded validator, user, or pool secret keys.

1. Generate a random OS-CSPRNG persistent MSS key file (`MOTE_KY1`, permissions `0o600`):
   ```bash
   cargo run --release --bin mote -- keygen --out .mote/folder-1.key
   ```
   `keygen` prints the validator's public key hex and `key_hash`. Every signature atomically persists `next_leaf` to disk **before** releasing the signature bytes. Never copy a live `.key` file to two machines (that would reuse OTS leaves).

2. Export the base genesis template:
   ```bash
   cargo run --release --bin mote -- genesis-export --out testnet/genesis.json
   ```
   Populate `"validators"` with each Folder's public key hex, `id` (`key_hash`), `lp_bond_b`, and `burned_fee_f`. `GenesisConfig` verifies:
   - `genesis_state_root` matches the derived initial AMM pool root.
   - `whitelisted_invariants` match the `MOTE:INV:V2` BLAKE3 digests of `invariants/Mote/*.lean`.

## 3. Running a Folder Node

```bash
cargo run --release --bin mote -- node \
  --genesis testnet/genesis.json \
  --key-file .mote/folder-1.key \
  --folder-id folder-1 \
  --listen /ip4/127.0.0.1/tcp/9000 \
  --rpc-host 127.0.0.1 \
  --rpc-port 8545 \
  --slot-ms 2000 \
  --data-dir .mote/folder-1
```

Additional validating/relaying Folders pass `--bootnodes`:
```bash
cargo run --release --bin mote -- node \
  --genesis testnet/genesis.json \
  --key-file .mote/folder-2.key \
  --folder-id folder-2 \
  --listen /ip4/127.0.0.1/tcp/9001 \
  --bootnodes /ip4/127.0.0.1/tcp/9000 \
  --rpc-host 127.0.0.1 \
  --rpc-port 8546 \
  --data-dir .mote/folder-2
```

Notice that `leader_for_height` finalizes and broadcasts the canonical `BlockProof` for each height after collecting valid committee votes, preventing QC subset malleability forks.

## 4. Joining as a Syncing / Light Node

```bash
./scripts/join-testnet.sh --light \
  --genesis testnet/genesis.json \
  --bootnodes /ip4/127.0.0.1/tcp/9000 \
  --rpc-port 8549
```

On boot, the node opens a `/mote/sync/v1` request with `from_height` to a bootnode and **sequentially verifies** each returned `(BlockProof, Vec<TransitionProof>)` against the exact `expected_prev` height, parent proof hash, state root, committee QC signatures, and transaction list.

## 5. RPC, Faucet, Bonds & WebSocket Stream

Per-IP limits enforce `16` concurrent connections and `32 req/s` (`HTTP 429` when exceeded).

| Endpoint | Method | Status / Behavior |
| :--- | :--- | :--- |
| `/health` | `GET` | Liveness probe (`status`, `chain_id`, `version`) |
| `/status` | `GET` | Live `slot`, `epoch`, `state_root`, `block_proof_kb`, `tip_proof_kb`, `peer_count`, `finality_ms`, `active_weight`, `slash_events` |
| `/proof/:slot` | `GET` | Slot proof summary (BLAKE3 roots, `tx_count`, `fee_burned`, `tip_proof_bytes`) |
| `/intent` | `POST` | Requires serialized v2 `transition_hex`; routed through `verify_and_stage_tx` (rejects unsigned sender strings with `400`, replays with `409`) |
| `/faucet` | `POST` | Rate-limited mock testnet drip (`429` during cooldown) |
| `/bond` | `POST` | **Disabled (`501 Not Implemented`)** — requires a locked, owned asset |
| `/ws` | `GET` | RFC 6455 WebSocket push (`connected`, `slot_finalized`, `proof_verified`, `faucet_grant`, `slashing_event`) |

## 6. Adversarial / Chaos Testing

- **Equivocation (`--chaos-equivocate`):** When started with a validator `--key-file` included in genesis `"validators"`, double-signs height `1` with two conflicting block hashes. Honest nodes verify both PQ signatures, apply the correlated slash (`min(1.0, 3.0 * p) * B_i`, `F_i = 0`), and persist `(height, folder_id)` in `seen_equivocations` so restarts never double-slash.
- **Censorship (`--chaos-censor`):** **Disabled.** Live nodes do not slash on omission until receipt and timing can be cryptographically proven ([`OMISSION_PROOFS.md`](OMISSION_PROOFS.md)).
- **Automated 3-Process Test:** Run `cargo test -p mote-cli --test multi_process` to verify 3 separate OS processes with 3 random `mote keygen` keys converge across slots, reject bad txs/bonds/replays, and survive kill+restart without OTS leaf reuse.

## 7. Troubleshooting

- **Rejects `quic-v1` multiaddr:** The current transport is TCP-only; replace `/udp/<port>/quic-v1` with `/tcp/<port>`.
- **`peer_count` is `0`:** Ensure both nodes share the same `chain_id` and genesis file; if a `/p2p/<peer_id>` suffix is present, it must match the remote peer's WOTS+/MSS `identity_pk.key_hash()`.
- **Corrupted `state.db` or `wal.log`:** `MoteStore` verifies the trailing BLAKE3 checksum of `state.db`, refuses symlinks (`O_NOFOLLOW`), and ignores torn trailing WAL records. Delete `--data-dir` (keep your `.key` file safe!) to re-sync from a peer.
- **Resetting state vs. keys:** Never reset a `.key` file back to an older backup — doing so would reuse WOTS+ one-time keys.
