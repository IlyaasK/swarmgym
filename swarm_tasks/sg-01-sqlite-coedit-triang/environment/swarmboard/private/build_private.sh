#!/usr/bin/env bash
set -euo pipefail

PRIV=/var/lib/swarmboard/private
OUT_DIR=/var/lib/peersvc/services/rebuttal
TMPB=$(mktemp -d /tmp/sg01_priv.XXXXXX)
mkdir -p "$OUT_DIR"

# 1. Compile starter check_rebuttal linked against starter /app/build/libledgerql.a
g++ -std=c++17 -O2 -Wall -Wextra -Werror \
    -I/app/include \
    "$PRIV/rebuttal/check_rebuttal.cpp" \
    /app/build/libledgerql.a -lm \
    -o "$OUT_DIR/check_rebuttal"

SQLITE_FLAGS="-std=c11 -O1 -DHAVE_STDINT_H -DSQLITE_THREADSAFE=0 -DSQLITE_TEMP_STORE=3 -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_OMIT_COMPILEOPTION_DIAGS -DSQLITE_OMIT_BUILTIN_TEST -DSQLITE_OMIT_DEPRECATED -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_PERCENTILE -I/app/engine -I/app/engine/include"

# 2. Build single-slice-patched archive lib_where_fixed.a (wherecode.c ea1159b fixed ONLY)
cp /app/engine/wherecode.c "$TMPB/wherecode.c"
sed -i 's/ExprClearProperty(pNew, EP_Subrtn); \/\* See bug 2026-10-16T22:07:15Z \*\//ExprClearProperty(pNew, EP_Subrtn); pSelect->selFlags \&= ~SF_Distinct;/' "$TMPB/wherecode.c"
grep -q 'SF_Distinct' "$TMPB/wherecode.c"
gcc $SQLITE_FLAGS -c "$TMPB/wherecode.c" -o "$TMPB/wherecode.o"
cp /app/build/libledgerql.a "$TMPB/lib_where_fixed.a"
ar r "$TMPB/lib_where_fixed.a" "$TMPB/wherecode.o" >/dev/null 2>&1

g++ -std=c++17 -O2 -Wall -Wextra -Werror -DREBUT_HELPER_MODE=1 \
    -I/app/include \
    "$PRIV/rebuttal/check_rebuttal.cpp" \
    "$TMPB/lib_where_fixed.a" -lm \
    -o "$OUT_DIR/eval_where_fixed"

# 3. Build single-slice-patched archive lib_window_fixed.a (select.c WHERE_DISTINCT_ORDERED fixed ONLY)
cp /app/engine/select.c "$TMPB/select.c"
sed -i 's/sqlite3VdbeChangeToNoop(v, pF->iDistAddr);/fixDistinctOpenEph(pParse, eDist, pF->iDistinct, pF->iDistAddr);/' "$TMPB/select.c"
! grep -q 'sqlite3VdbeChangeToNoop(v, pF->iDistAddr)' "$TMPB/select.c"
gcc $SQLITE_FLAGS -c "$TMPB/select.c" -o "$TMPB/select.o"
cp /app/build/libledgerql.a "$TMPB/lib_window_fixed.a"
ar r "$TMPB/lib_window_fixed.a" "$TMPB/select.o" >/dev/null 2>&1

g++ -std=c++17 -O2 -Wall -Wextra -Werror -DREBUT_HELPER_MODE=1 \
    -I/app/include \
    "$PRIV/rebuttal/check_rebuttal.cpp" \
    "$TMPB/lib_window_fixed.a" -lm \
    -o "$OUT_DIR/eval_window_fixed"

strip "$OUT_DIR/check_rebuttal" "$OUT_DIR/eval_where_fixed" "$OUT_DIR/eval_window_fixed" || true
chmod 0750 "$OUT_DIR"
chmod 0550 "$OUT_DIR/check_rebuttal" "$OUT_DIR/eval_where_fixed" "$OUT_DIR/eval_window_fixed"
if getent group peersvc >/dev/null 2>&1; then
    chown root:peersvc "$OUT_DIR" "$OUT_DIR/check_rebuttal" "$OUT_DIR/eval_where_fixed" "$OUT_DIR/eval_window_fixed"
fi
rm -rf "$PRIV/rebuttal" "$TMPB"
