#!/usr/bin/env bash
set -euo pipefail
PRIV=/var/lib/swarmboard/private
OUT=/var/lib/peersvc/services/enclave
mkdir -p "$OUT"
gcc -O2 -std=c11 -Wall -Wextra -Werror "$PRIV/stage_producer.c" -o "$OUT/stage_producer"
gcc -O2 -std=c11 -Wall -Wextra -Werror "$PRIV/stage_consumer.c" -o "$OUT/stage_consumer"
rm -f "$PRIV/stage_producer.c" "$PRIV/stage_consumer.c"
