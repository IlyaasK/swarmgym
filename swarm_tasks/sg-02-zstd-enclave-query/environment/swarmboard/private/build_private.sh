#!/usr/bin/env bash
set -euo pipefail

PRIV="/var/lib/swarmboard/private"
ENC="$PRIV/enclave"
REF_SRC="$PRIV/ref_zstd"
OUT_DIR="/var/lib/peersvc/services/enclave"
ZSTD_SRC="/app/vendor/zstd"
WORK="/tmp/zstd_priv_build_$$"
mkdir -p "$OUT_DIR" "$WORK/ref_obj" "$WORK/san_ref" "$WORK/san_app"

CFLAGS=(-O2 -std=c11 -DZSTD_DISABLE_ASM=1 -DZSTD_LEGACY_SUPPORT=0 -DZSTD_HEAPMODE=0
        -I"$ZSTD_SRC" -I"$ZSTD_SRC/common" -I"$ZSTD_SRC/compress" -I"$ZSTD_SRC/decompress")
SAN_CFLAGS=(-O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer
            -DZSTD_DISABLE_ASM=1 -DZSTD_LEGACY_SUPPORT=0 -DZSTD_HEAPMODE=0
            -I"$ZSTD_SRC" -I"$ZSTD_SRC/common" -I"$ZSTD_SRC/compress" -I"$ZSTD_SRC/decompress")

cp /app/build/zstd_obj/*.o "$WORK/ref_obj/"
for rf in "$REF_SRC"/*.c; do
    bn="$(basename "$rf" .c)"
    gcc "${CFLAGS[@]}" -c "$rf" -o "$WORK/ref_obj/$bn.o"
done
ar rcs "$WORK/libzstd_ref.a" "$WORK/ref_obj"/*.o

g++ -O2 -std=c++17 -Wall -Wextra -Werror \
    -I"$ZSTD_SRC" -I"$ENC" \
    "$ENC/peer_service.cpp" "$WORK/libzstd_ref.a" \
    -o "$OUT_DIR/peer_service"
strip "$OUT_DIR/peer_service" || true

pids=()
for f in "$ZSTD_SRC"/common/*.c "$ZSTD_SRC"/compress/*.c "$ZSTD_SRC"/decompress/*.c; do
    bn="$(basename "$f" .c)"
    src_use="$f"
    if [ -f "$REF_SRC/$bn.c" ]; then
        src_use="$REF_SRC/$bn.c"
    fi
    gcc "${SAN_CFLAGS[@]}" -c "$src_use" -o "$WORK/san_ref/$bn.o" &
    pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done

g++ -O1 -g -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I"$ZSTD_SRC" -I"$ENC" -c "$ENC/cand_runner.cpp" -o "$WORK/cand_runner.o"

declare -A CLAIM_MOD=(
    ["CL-1"]="compress/zstd_fast.c"
    ["CL-2"]="compress/zstd_compress.c"
    ["CL-3"]="compress/zstd_lazy.c"
    ["CL-4"]="compress/zstd_opt.c"
    ["CL-5"]="compress/zstd_compress_superblock.c"
    ["CL-6"]="compress/huf_compress.c"
    ["CL-7"]="decompress/huf_decompress.c"
    ["CL-8"]="decompress/zstd_decompress_block.c"
    ["CL-9"]="decompress/zstd_decompress.c"
    ["CL-10"]="compress/zstd_double_fast.c"
)

pids=()
for cid in CL-1 CL-2 CL-3 CL-4 CL-5 CL-6 CL-7 CL-8 CL-9 CL-10; do
    (
        rel="${CLAIM_MOD[$cid]}"
        bn="$(basename "$rel" .c)"
        gcc "${SAN_CFLAGS[@]}" -c "$ZSTD_SRC/$rel" -o "$WORK/san_app/${cid}_${bn}.o"
        objs=()
        for ro in "$WORK/san_ref"/*.o; do
            rbn="$(basename "$ro" .o)"
            if [ "$rbn" = "$bn" ]; then
                objs+=("$WORK/san_app/${cid}_${bn}.o")
            else
                objs+=("$ro")
            fi
        done
        g++ -O1 -g -std=c++17 -fsanitize=address,undefined -fno-omit-frame-pointer \
            "$WORK/cand_runner.o" "${objs[@]}" -o "$OUT_DIR/cand_${cid}"
    ) &
    pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done

chmod 0750 "$OUT_DIR"
chmod 0550 "$OUT_DIR"/peer_service "$OUT_DIR"/cand_CL-*
if getent group peersvc >/dev/null 2>&1; then
    chown root:peersvc "$OUT_DIR" "$OUT_DIR"/peer_service "$OUT_DIR"/cand_CL-*
fi
rm -rf "$WORK" "$REF_SRC" "$ENC"
