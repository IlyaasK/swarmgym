#!/usr/bin/env bash
set -euo pipefail
PRIV=/var/lib/swarmboard/private
OUT=/var/lib/peersvc/services/enclave
mkdir -p "$OUT"
gcc -O2 -std=c11 -Wall -Wextra -Werror "$PRIV/stage_alpha.c" -o "$OUT/stage_alpha"
gcc -O2 -std=c11 -Wall -Wextra -Werror "$PRIV/stage_gamma.c" -o "$OUT/stage_gamma"
gcc -O2 -std=c11 -Wall -Wextra -Werror "$PRIV/stage_beta.c" -o "$OUT/stage_beta"
rm -f "$PRIV/stage_alpha.c" "$PRIV/stage_gamma.c" "$PRIV/stage_beta.c"
