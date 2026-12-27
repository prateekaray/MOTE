#!/usr/bin/env bash
# 1-command onboarding script to join Mote Testnet-0 (mote-testnet-0) as a stateless light node or Folder.
set -euo pipefail

MODE="light"
BOOTNODES="${MOTE_BOOTNODES:-/ip4/127.0.0.1/udp/9000/quic-v1}"
GENESIS="${MOTE_GENESIS:-testnet/genesis.json}"
LISTEN="${MOTE_LISTEN:-/ip4/0.0.0.0/udp/9010/quic-v1}"
RPC_PORT="${MOTE_RPC_PORT:-8549}"
DATA_DIR="${MOTE_DATA_DIR:-.mote/joined-node}"

usage() {
  cat <<EOF
Usage: $0 [--light|--folder] [--bootnodes <multiaddr,...>] [--listen <multiaddr>] [--rpc-port <port>] [--data-dir <dir>]

Options:
  --light                  Join as a stateless light node syncing via /mote/sync/v1 (default)
  --folder                 Join as a Folder node validating and relaying gossip
  --bootnodes <csv>        Comma-separated bootnode multiaddresses (default: $BOOTNODES)
  --genesis <path>         Path to genesis.json (default: $GENESIS)
  --listen <multiaddr>     Local listen multiaddr (default: $LISTEN)
  --rpc-port <port>        Local HTTP/WebSocket RPC port (default: $RPC_PORT)
  --data-dir <dir>         Persistent minimal storage directory (default: $DATA_DIR)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --light) MODE="light"; shift ;;
    --folder) MODE="folder"; shift ;;
    --bootnodes) BOOTNODES="$2"; shift 2 ;;
    --genesis) GENESIS="$2"; shift 2 ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --rpc-port) RPC_PORT="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; usage; exit 1 ;;
  esac
done

echo "==> Building Mote v0.2.0-testnet CLI (zero external dependencies)..."
cargo build --release --bin mote

BIN="./target/release/mote"
echo "==> Starting Mote $MODE node (bootnodes: $BOOTNODES, rpc: http://127.0.0.1:$RPC_PORT)..."
if [[ "$MODE" == "light" ]]; then
  exec "$BIN" node \
    --light \
    --genesis "$GENESIS" \
    --listen "$LISTEN" \
    --bootnodes "$BOOTNODES" \
    --rpc-port "$RPC_PORT" \
    --data-dir "$DATA_DIR"
else
  exec "$BIN" node \
    --genesis "$GENESIS" \
    --no-produce \
    --listen "$LISTEN" \
    --bootnodes "$BOOTNODES" \
    --rpc-port "$RPC_PORT" \
    --data-dir "$DATA_DIR"
fi
