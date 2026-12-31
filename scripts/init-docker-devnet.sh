#!/usr/bin/env bash
# Generates validator keys, light-node key, chaos keys, and a matching devnet genesis.json
# for docker-compose.testnet.yml (writes under ./.mote/docker-devnet by default).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${MOTE_DEVNET_DIR:-$REPO_ROOT/.mote/docker-devnet}"
HEIGHT="${MOTE_MSS_HEIGHT:-8}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/folder-1" "$OUT_DIR/folder-2" "$OUT_DIR/folder-3" \
  "$OUT_DIR/light" "$OUT_DIR/chaos" "$OUT_DIR/chaos-censor"
chmod 0700 "$OUT_DIR" "$OUT_DIR/folder-1" "$OUT_DIR/folder-2" "$OUT_DIR/folder-3" \
  "$OUT_DIR/light" "$OUT_DIR/chaos" "$OUT_DIR/chaos-censor"

cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --locked --release --bin mote
BIN="$REPO_ROOT/target/release/mote"

parse_field() {
  local label="$1"
  awk -F': ' -v lbl="$label" '$1 ~ lbl {print $2}' | tr -d '[:space:]'
}

VALIDATORS_JSON=""
for name in folder-1 folder-2 folder-3; do
  OUT="$("$BIN" keygen --out "$OUT_DIR/$name/validator_key.bin" --height "$HEIGHT")"
  chmod 0600 "$OUT_DIR/$name/validator_key.bin"
  ID="$(printf '%s\n' "$OUT" | parse_field 'id')"
  PK="$(printf '%s\n' "$OUT" | parse_field 'public_key_hex')"
  ENTRY="{\"name\":\"$name\",\"id\":\"$ID\",\"public_key_hex\":\"$PK\",\"lp_bond_b\":34000000,\"burned_fee_f\":600000}"
  if [[ -z "$VALIDATORS_JSON" ]]; then
    VALIDATORS_JSON="$ENTRY"
  else
    VALIDATORS_JSON="$VALIDATORS_JSON,$ENTRY"
  fi
done

LIGHT_OUT="$("$BIN" keygen --out "$OUT_DIR/light/validator_key.bin" --height "$HEIGHT")"
chmod 0600 "$OUT_DIR/light/validator_key.bin"
LIGHT_ID="$(printf '%s\n' "$LIGHT_OUT" | parse_field 'id')"

"$BIN" keygen --out "$OUT_DIR/chaos/validator_key.bin" --height "$HEIGHT" >/dev/null
chmod 0600 "$OUT_DIR/chaos/validator_key.bin"
"$BIN" keygen --out "$OUT_DIR/chaos-censor/validator_key.bin" --height "$HEIGHT" >/dev/null
chmod 0600 "$OUT_DIR/chaos-censor/validator_key.bin"

BASE_GENESIS="$OUT_DIR/base-genesis.json"
"$BIN" genesis-export --out "$BASE_GENESIS"

python3 - "$BASE_GENESIS" "$OUT_DIR/genesis.json" "$VALIDATORS_JSON" <<'PY'
import json, sys
base_path, out_path, vals_raw = sys.argv[1], sys.argv[2], sys.argv[3]
with open(base_path, "r", encoding="utf-8") as f:
    doc = json.load(f)
doc["chain_id"] = "mote-docker-devnet"
doc["validators"] = json.loads("[" + vals_raw + "]")
doc["bootnodes"] = ["/dns4/folder-1/tcp/9000", "/dns4/folder-2/tcp/9001", "/dns4/folder-3/tcp/9002"]
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
PY
rm -f "$BASE_GENESIS"

cat > "$OUT_DIR/.env" <<EOF
MOTE_DEVNET_DIR=$OUT_DIR
MOTE_LIGHT_PEER_ID=$LIGHT_ID
MOTE_UID=$(id -u)
MOTE_GID=$(id -g)
EOF

echo "Initialized Docker devnet at $OUT_DIR"
echo "Run:"
echo "  set -a && source '$OUT_DIR/.env' && set +a"
echo "  MOTE_P2P_HOST=0.0.0.0 MOTE_RPC_HOST=0.0.0.0 docker compose -f docker-compose.testnet.yml up --build"
