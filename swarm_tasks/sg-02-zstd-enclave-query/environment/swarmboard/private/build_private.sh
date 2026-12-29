#!/usr/bin/env bash
set -euo pipefail

PRIV="/var/lib/swarmboard/private"
OLD_ENC="$PRIV/enclave"
SRC="$OLD_ENC/peer_service.cpp"
OUT_DIR="/var/lib/peersvc/services/enclave"
OUT="$OUT_DIR/peer_service"

mkdir -p "$OUT_DIR"

g++ -O2 -std=c++17 -Wall -Wextra -Werror \
    -I/app/vendor/zstd \
    "$SRC" /app/build/libzstd_core.a \
    -o "$OUT"

strip "$OUT" || true
chmod 0750 "$OUT_DIR"
chmod 0550 "$OUT"
if getent group peersvc >/dev/null 2>&1; then
    chown root:peersvc "$OUT_DIR" "$OUT"
fi
rm -f "$SRC" "$OLD_ENC/peer_service"
