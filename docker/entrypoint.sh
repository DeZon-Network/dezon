#!/bin/sh
# Dezon node entrypoint.
#
# Default behavior: run `dezon-node start` with role/ports/wiring chosen via
# environment variables, so the same image boots any node role:
#
#   docker compose up                                   # validator (defaults)
#   DEZON_NODE_TYPE=full  ...                           # full node
#   DEZON_NODE_TYPE=light DEZON_BOOTSTRAP=/dns4/... ... # light node w/ peer
#
# If the first argument is one of the project binaries (`dezon-node` /
# `dezon-wallet`), the arguments are passed through verbatim — useful for
# one-off commands via `docker compose run`, e.g.:
#   docker compose run --rm node dezon-node index-kb ...
#   docker compose run --rm node dezon-wallet keygen ...
set -e

# --- Passthrough for explicit binary invocations -----------------------------
case "${1:-}" in
  dezon-node|dezon-wallet)
    exec "$@"
    ;;
esac

# --- Default: assemble `dezon-node start` from the environment ---------------
NODE_TYPE="${DEZON_NODE_TYPE:-validator}"
P2P_PORT="${DEZON_P2P_PORT:-7000}"
API_PORT="${DEZON_API_PORT:-8000}"
QDRANT_URL="${DEZON_QDRANT_URL:-http://qdrant:6333}"
KB_DIR="${DEZON_KB_DIR:-/app/kb}"
DATA_DIR="${DEZON_DATA_DIR:-/data}"
KEY_FILE="${DEZON_KEY_FILE:-/data/node_key.json}"

set -- dezon-node start \
  --node-type="$NODE_TYPE" \
  --port="$P2P_PORT" \
  --api-port="$API_PORT" \
  --qdrant-url="$QDRANT_URL" \
  --kb-dir="$KB_DIR" \
  --data-dir="$DATA_DIR" \
  --key-file="$KEY_FILE"

# Optional bootstrap peer(s) — whitespace-separated, each becomes a --peer.
if [ -n "$DEZON_BOOTSTRAP" ]; then
  # shellcheck disable=SC2086
  for p in $DEZON_BOOTSTRAP; do
    set -- "$@" --peer="$p"
  done
fi

exec "$@"
