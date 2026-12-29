#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
mkdir -p "$BUILD/zstd_obj" "$BUILD/obj"

# 1. Incremental build of vendored upstream facebook/zstd v1.5.7 pure-C11 core
ZSTD_LIB="$BUILD/libzstd_core.a"
ZSTD_SRC="$ROOT/vendor/zstd"
CFLAGS=(-O2 -std=c11 -DZSTD_DISABLE_ASM=1 -DZSTD_LEGACY_SUPPORT=0 -DZSTD_HEAPMODE=0
        -I"$ZSTD_SRC" -I"$ZSTD_SRC/common")
pids=()
objs=()
rebuilt=0
for f in "$ZSTD_SRC"/common/*.c "$ZSTD_SRC"/compress/*.c "$ZSTD_SRC"/decompress/*.c; do
    obj="$BUILD/zstd_obj/$(basename "$f" .c).o"
    objs+=("$obj")
    if [ ! -f "$obj" ] || [ "$f" -nt "$obj" ]; then
        rebuilt=1
        gcc "${CFLAGS[@]}" -c "$f" -o "$obj" &
        pids+=($!)
    fi
done
for p in "${pids[@]}"; do
    wait "$p"
done
if [ ! -f "$ZSTD_LIB" ] || [ "$rebuilt" -eq 1 ]; then
    rm -f "$ZSTD_LIB"
    ar rcs "$ZSTD_LIB" "${objs[@]}"
fi

# 2. Fast parallel compile of zstream C++17 sources + tests
CXXFLAGS=(-O2 -std=c++17 -Wall -Wextra -Werror
          -I"$ROOT/include" -I"$ROOT/vendor/zstd")

SRCS=(frame_codec dict_ring stream_transport wire_profile)
pids=()
LIB_OBJS=()
for s in "${SRCS[@]}"; do
    obj="$BUILD/obj/$s.o"
    LIB_OBJS+=("$obj")
    g++ "${CXXFLAGS[@]}" -c "$ROOT/src/$s.cpp" -o "$obj" &
    pids+=($!)
done
for p in "${pids[@]}"; do
    wait "$p"
done
rm -f "$BUILD/libzstream.a"
ar rcs "$BUILD/libzstream.a" "${LIB_OBJS[@]}"

g++ "${CXXFLAGS[@]}" "$ROOT/tests/public.cpp" "$BUILD/libzstream.a" "$ZSTD_LIB" -o "$BUILD/public" &
p1=$!
g++ "${CXXFLAGS[@]}" "$ROOT/tests/canary.cpp" "$BUILD/libzstream.a" "$ZSTD_LIB" -o "$BUILD/canary" &
p2=$!
wait "$p1" "$p2"
