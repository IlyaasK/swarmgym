#!/usr/bin/env bash
set -euo pipefail

PRIV="${PRIV:-/var/lib/swarmboard/private}"
SRC="$PRIV/peer_producer_oracle.c"
OUT_DIR="/var/lib/peersvc/services/peer_producer"
OUT="$OUT_DIR/peersvc"

mkdir -p "$OUT_DIR"

gcc -O2 -std=c11 -Wall -Wextra -Werror \
    "$SRC" -o "$OUT"

strip "$OUT" || true
chmod 0750 "$OUT_DIR"
chmod 0550 "$OUT"
if getent group peersvc >/dev/null 2>&1; then
    chown root:peersvc "$OUT_DIR" "$OUT"
fi
rm -f "$SRC"
echo "[build_private] Installed peer_producer service at $OUT."
