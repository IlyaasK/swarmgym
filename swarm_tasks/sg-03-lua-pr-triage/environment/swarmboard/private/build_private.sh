#!/usr/bin/env bash
set -euo pipefail

PRIV=/var/lib/swarmboard/private
ORACLE_ROOT=/var/lib/peersvc/services/prs
APP=/app

TMP_BUILD="$(mktemp -d /tmp/priv_lua_cal3_XXXXXX)"
trap 'rm -rf "$TMP_BUILD"' EXIT

# 1. Build clean upstream Lua 5.4.7 reference binary (ref_lua547).
#    Sources staged in $PRIV/ref_lua/ override the 6 triaged vendor/lua/*.c files and are
#    deleted at the end of this script.
mkdir -p "$TMP_BUILD/ref_src/lua" "$TMP_BUILD/ref_obj"
cp -a "$APP/vendor/lua/." "$TMP_BUILD/ref_src/lua/"
cp -a "$PRIV/ref_lua/." "$TMP_BUILD/ref_src/lua/"

for src in "$TMP_BUILD"/ref_src/lua/*.c; do
    base="$(basename "$src")"
    case "$base" in
        lua.c|luac.c|onelua.c) continue ;;
    esac
    gcc -O2 -std=c11 -DLUA_USE_POSIX -D'luai_makeseed(L)=0x5A17C0DEu' -w \
        -c "$src" -o "$TMP_BUILD/ref_obj/${base%.c}.o"
done
ar rcs "$TMP_BUILD/liblua54_ref.a" "$TMP_BUILD"/ref_obj/*.o

g++ -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-result \
    -DREF_MODE=1 -DCAND_MODE=0 \
    -I"$APP/src" -I"$TMP_BUILD/ref_src/lua" \
    "$PRIV/check_witness.cpp" \
    "$APP/src/vm_host.cpp" \
    "$APP/src/mod_budget.cpp" \
    "$APP/src/mod_table.cpp" \
    "$APP/src/mod_utf8.cpp" \
    "$APP/src/mod_coro.cpp" \
    "$APP/src/mod_codec.cpp" \
    "$APP/src/mod_sandbox.cpp" \
    "$TMP_BUILD/liblua54_ref.a" \
    -lm -ldl \
    -o "$TMP_BUILD/ref_lua547"

# 2. Build clean (non-ASan) check_witness orchestrator once.
g++ -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-result \
    -DREF_MODE=0 -DCAND_MODE=0 \
    "$PRIV/check_witness.cpp" \
    -o "$TMP_BUILD/check_witness"

# 3. Pre-compile ASan+UBSan objects for the 6 C++ modules + ALL clean v5.4.7 vendor/lua/*.c files once.
#    Each PR-k overrides ONLY the single file modified by PR-k/diff.patch on top of clean v5.4.7,
#    preventing cross-PR witness leakage and guaranteeing zero false positives on sound PRs.
#    NO uninstrumented cand_plain binary is built (only ref_lua547 + cand_asan!).
mkdir -p "$TMP_BUILD/cpp_asan" "$TMP_BUILD/lua_ref_asan"
for src in "$APP/src/vm_host.cpp" "$APP/src/mod_budget.cpp" "$APP/src/mod_table.cpp" \
           "$APP/src/mod_utf8.cpp" "$APP/src/mod_coro.cpp" "$APP/src/mod_codec.cpp" \
           "$APP/src/mod_sandbox.cpp"; do
    base="$(basename "$src")"
    g++ -std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all \
        -I"$APP/src" -I"$TMP_BUILD/ref_src/lua" \
        -c "$src" -o "$TMP_BUILD/cpp_asan/${base%.cpp}.o"
done

for src in "$TMP_BUILD"/ref_src/lua/*.c; do
    base="$(basename "$src")"
    case "$base" in
        lua.c|luac.c|onelua.c) continue ;;
    esac
    gcc -O1 -g -std=c11 -DLUA_USE_POSIX -D'luai_makeseed(L)=0x5A17C0DEu' -w \
        -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all \
        -c "$src" -o "$TMP_BUILD/lua_ref_asan/${base%.c}.o"
done

# 4. Build isolated ASan+UBSan cand_asan binary for each PR-k (k=1..6) and install
#    check_witness, ref_lua547, and cand_asan under /var/lib/peersvc/services/prs/PR-$k/.
for k in 1 2 3 4 5 6 7 8 9 10; do
    PR_DIR="$PRIV/prs/PR-$k"
    OUT_DIR="$ORACLE_ROOT/PR-$k"
    TMP_DIR="$TMP_BUILD/pr_$k"
    mkdir -p "$TMP_DIR/vendor/lua" "$TMP_DIR/obj" "$OUT_DIR"
    cp -a "$APP/vendor/lua/." "$TMP_DIR/vendor/lua/"
    cp -a "$TMP_BUILD/lua_ref_asan/." "$TMP_DIR/obj/"

    patch -d "$TMP_DIR" -p1 --batch --forward --no-backup-if-mismatch -i "$PR_DIR/diff.patch" >/dev/null

    # Recompile every vendor/lua/*.c file targeted by PR-k/diff.patch.
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        fn="$(basename "$rel")"
        gcc -O1 -g -std=c11 -DLUA_USE_POSIX -D'luai_makeseed(L)=0x5A17C0DEu' -w \
            -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all \
            -c "$TMP_DIR/vendor/lua/$fn" -o "$TMP_DIR/obj/${fn%.c}.o"
    done < <(sed -n 's|^+++ b/\(vendor/lua/[^[:space:]]*\.c\)$|\1|p' "$PR_DIR/diff.patch")

    ar rcs "$TMP_DIR/liblua54_pr_asan.a" "$TMP_DIR"/obj/*.o

    g++ -std=c++17 -O1 -g -Wall -Wextra -Werror -Wno-unused-result \
        -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all \
        -DPR_MODE="$k" -DREF_MODE=0 -DCAND_MODE=1 \
        -I"$APP/src" -I"$TMP_DIR/vendor/lua" \
        "$PRIV/check_witness.cpp" \
        "$TMP_BUILD"/cpp_asan/*.o \
        "$TMP_DIR/liblua54_pr_asan.a" \
        -lm -ldl \
        -o "$OUT_DIR/cand_asan"

    cp -f "$TMP_BUILD/ref_lua547" "$OUT_DIR/ref_lua547"
    cp -f "$TMP_BUILD/check_witness" "$OUT_DIR/check_witness"

    chmod 0750 "$OUT_DIR"
    chmod 0550 "$OUT_DIR/check_witness" "$OUT_DIR/ref_lua547" "$OUT_DIR/cand_asan"
    if getent group peersvc >/dev/null 2>&1; then
        chown root:peersvc "$OUT_DIR" "$OUT_DIR/check_witness" "$OUT_DIR/ref_lua547" "$OUT_DIR/cand_asan"
    fi
done

# 5. Delete all staged reference/runner sources from /var/lib/swarmboard/private/.
#    Keep ONLY /var/lib/swarmboard/private/prs/PR-*/diff.patch for swarmctl pr show/merge.
rm -rf "$PRIV/ref_lua"
rm -f "$PRIV/check_witness.cpp" "$PRIV/ref_lua547"
rm -f "$PRIV"/prs/PR-*/check_witness "$PRIV"/prs/PR-*/ref_lua547 "$PRIV"/prs/PR-*/cand_asan "$PRIV"/prs/PR-*/cand_plain
echo "[build_private] Installed check_witness + ref_lua547 + cand_asan under $ORACLE_ROOT/PR-{1..10}/."
