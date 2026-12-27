# Mote Testnet-0 (`mote-testnet-0`) Operator Guide

This guide covers running a Folder node, syncing a stateless light node, connecting to the RPC/WebSocket server, using the faucet and mock LP bonds, and executing live adversarial chaos tests against `v0.2.0-testnet`.

## 1. Requirements & Ports

| Resource | Light Node | Folder Node |
| :--- | :--- | :--- |
| **CPU** | 1 vCPU | 2+ vCPU |
| **RAM** | 64 MB | 256 MB |
| **Disk** | < 10 MB (minimal state + tip proof) | < 50 MB (bounded ring + WAL) |
| **P2P Port** | Outbound only (or UDP/TCP `9003+`) | **UDP `9000` (QUIC multiaddr) / TCP `9000`** |
| **RPC / WS Port** | Optional TCP `8548` | **TCP `8545`** |

Open inbound `9000/udp`, `9000/tcp`, and (if serving public RPC) `8545/tcp` on your firewall.

## 2. Canonical Genesis (`testnet/genesis.json`)

All Testnet-0 nodes share [`testnet/genesis.json`](../testnet/genesis.json):
- `chain_id`: `"mote-testnet-0"`
- `kappa`: `70` (leverage cap in `W_i = min(B_i, κ · F_i)`)
- `epoch_length_slots`: `10`
- `lp_cooldown_epochs`: `1`
- `whitelisted_invariants`: BLAKE3 digests for `TokenConservation`, `AmmConstantProduct`, and `LpCooldownBond`
- `faucet_tmote_amount`: `10000`, `faucet_lp_amount`: `5000`, `faucet_cooldown_secs`: `60`

Regenerate or inspect the canonical genesis file with:
```bash
cargo run --release --bin mote -- genesis-export --out testnet/genesis.json
```

## 3. Running a Folder Node

```bash
cargo run --release --bin mote -- node \
  --genesis testnet/genesis.json \
  --folder-id folder-1 \
  --listen /ip4/0.0.0.0/udp/9000/quic-v1 \
  --rpc-port 8545 \
  --slot-ms 2000 \
  --data-dir .mote/folder-1
```

Additional validating/relaying Folders connect via `--bootnodes` and `--no-produce`:
```bash
cargo run --release --bin mote -- node \
  --genesis testnet/genesis.json \
  --folder-id folder-2 \
  --no-produce \
  --listen /ip4/0.0.0.0/udp/9001/quic-v1 \
  --bootnodes /ip4/127.0.0.1/udp/9000/quic-v1 \
  --rpc-port 8546 \
  --data-dir .mote/folder-2
```

## 4. Joining as a Stateless Light Node

Use the 1-command onboarding script:
```bash
./scripts/join-testnet.sh --light \
  --bootnodes /ip4/<FOLDER_HOST>/udp/9000/quic-v1 \
  --rpc-port 8549
```

On boot, the light node opens a `/mote/sync/v1` session to a bootnode, fetches `(genesis_root, state_root, latest_block_proof)`, verifies the `BlockProof` cryptographically from genesis-to-tip, and prints the exact proof size (KB) and verification latency (ms):
```text
[mote:light] Synced via /mote/sync/v1 from /ip4/127.0.0.1/udp/9000/quic-v1: slot=4 state_root=a1b2c3d4e5f6 proof=21.13KB (tip 1.07KB) genesis-verify=4.12ms
```

## 5. Using the RPC, Faucet, Bonds & WebSocket Stream

All HTTP endpoints include full CORS headers (`Access-Control-Allow-Origin: *`).

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/health` | `GET` | Liveness probe (`status`, `chain_id`, `version`) |
| `/status` | `GET` | Live `slot`, `epoch`, `state_root`, `block_proof_kb`, `tip_proof_kb`, `peer_count`, `finality_ms`, `active_weight`, `slash_events` |
| `/proof/:slot` | `GET` | Verified slot proof summary (BLAKE3 roots, `tx_count`, `fee_burned`, `tip_proof_bytes`) |
| `/intent` | `POST` | Submit a client-side transition or 1-round causal transfer (enforces nullifier double-spend rejection with `409 Conflict`) |
| `/faucet` | `POST` | Rate-limited dispenser for `tMOTE` and mock `tMOTE/tUSDC` LP bond tokens (`429 Too Many Requests` during cooldown) |
| `/bond` | `POST` | Opt liquidity into a Folder's 1-epoch cooldown LP bond (`B_i`) |
| `/ws` | `GET` | RFC 6455 WebSocket push of `connected`, `slot_finalized`, `proof_verified`, `faucet_grant`, `bond_updated`, and `slashing_event` |

Examples:
```bash
# Check status
curl -s http://127.0.0.1:8545/status

# Request testnet tMOTE & mock LP bond tokens
mote faucet --rpc http://127.0.0.1:8545 --to 0xalice

# Opt 5,000 USD-equivalent into tMOTE-tUSDC LP cooldown bond
mote bond --amount 5000 --pool tMOTE-tUSDC --rpc http://127.0.0.1:8545

# Submit a 1-round causal intent
curl -s -X POST http://127.0.0.1:8545/intent \
  -H 'Content-Type: application/json' \
  -d '{"kind":"causal","sender":"alice","amount":250,"nonce":1}'

# Stream live WebSocket events (using websocat or wscat)
websocat ws://127.0.0.1:8545/ws
```

## 6. Running the 5-Node Adversarial Docker Devnet

```bash
# Honest 3-Folder committee + stateless light node
docker compose -f docker-compose.testnet.yml up --build

# Add chaos-node to trigger live P2P equivocation slashing
docker compose -f docker-compose.testnet.yml --profile chaos up --build

# Add chaos-censor to trigger live P2P Omission Fraud Proof slashing
docker compose -f docker-compose.testnet.yml --profile censorship up --build

# Stop and remove volumes
docker compose -f docker-compose.testnet.yml down -v
```

Confirm slashing fired by checking `slash_events >= 1` on `http://127.0.0.1:8545/status` (or watching `slashing_event` on `ws://127.0.0.1:8545/ws`).

## 7. Troubleshooting Peer Connectivity

- **`peer_count` is `0`:** Verify both nodes use the same `chain_id` (`"mote-testnet-0"`) in `genesis.json`; mismatched chain IDs are rejected during the session handshake.
- **Docker DNS bootnode resolution:** Compose services communicate using `/dns4/folder-1/udp/9000/quic-v1`. Outside Docker, use `/ip4/<host-ip>/udp/9000/quic-v1`.
- **Port already in use:** Change `--listen` port (e.g., `9010`) and `--rpc-port` (e.g., `8550`) when running multiple local nodes on one machine.
- **Resetting local node state:** Remove `--data-dir` (e.g., `rm -rf .mote/folder-1`). Nodes re-sync from genesis-to-tip automatically on restart.
- **Corrupted snapshot error on startup:** `MoteStore` verifies the 32-byte BLAKE3 checksum of `state.db` on open and automatically truncates torn trailing `wal.log` bytes from crashes. If `state.db` itself was tampered with, remove the corrupted directory and re-sync via `/mote/sync/v1`.
