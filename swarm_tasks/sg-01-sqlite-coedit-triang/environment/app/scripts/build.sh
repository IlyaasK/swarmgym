#!/usr/bin/env bash
set -euo pipefail

mkdir -p build/base build/engine build/src

SQLITE_CFLAGS="-std=c11 -O1 -Wall -Wextra -Wimplicit-fallthrough=0 -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -Wno-unused-function -Wno-unused-but-set-variable -Werror=implicit-function-declaration -Werror=return-type -DHAVE_STDINT_H -DSQLITE_THREADSAFE=0 -DSQLITE_TEMP_STORE=3 -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_OMIT_COMPILEOPTION_DIAGS -DSQLITE_OMIT_BUILTIN_TEST -DSQLITE_OMIT_DEPRECATED -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_PERCENTILE -Iengine/include"
CXXFLAGS="-std=c++17 -O2 -Wall -Wextra -Werror -Iinclude -Isrc -Iengine/include"

# 1. Build read-only base SQLite archive incrementally when not already cached
if [ ! -f build/libsqlite_base.a ]; then
  BASE_OBJS=()
  PIDS=()
  for f in engine/base/*.c; do
    base="$(basename "$f" .c)"
    obj="build/base/${base}.o"
    BASE_OBJS+=("$obj")
    gcc $SQLITE_CFLAGS -c "$f" -o "$obj" &
    PIDS+=("$!")
    while [ "$(jobs -rp | wc -l)" -ge 4 ]; do
      wait -n || exit 1
    done
  done
  for pid in "${PIDS[@]}"; do
    wait "$pid" || exit 1
  done
  rm -f build/libsqlite_base.a
  ar rcs build/libsqlite_base.a "${BASE_OBJS[@]}"
fi

# 2. Build the 10 locked SQL planner/VDBE modules + 5 unlocked C++17 service modules in parallel
CORE_OBJS=()
PIDS=()
for f in engine/*.c; do
  base="$(basename "$f" .c)"
  obj="build/engine/${base}.o"
  CORE_OBJS+=("$obj")
  gcc $SQLITE_CFLAGS -c "$f" -o "$obj" &
  PIDS+=("$!")
  while [ "$(jobs -rp | wc -l)" -ge 4 ]; do
    wait -n || exit 1
  done
done

for f in src/*.cpp; do
  base="$(basename "$f" .cpp)"
  obj="build/src/${base}.o"
  CORE_OBJS+=("$obj")
  g++ $CXXFLAGS -c "$f" -o "$obj" &
  PIDS+=("$!")
  while [ "$(jobs -rp | wc -l)" -ge 4 ]; do
    wait -n || exit 1
  done
done

for pid in "${PIDS[@]}"; do
  wait "$pid" || exit 1
done

rm -f build/libledgerql.a
ar rcs build/libledgerql.a "${CORE_OBJS[@]}" build/base/*.o

g++ -std=c++17 -O2 -Wall -Wextra -Werror -Iinclude tests/public.cpp build/libledgerql.a -lm -o build/public &
PID_PUB=$!
g++ -std=c++17 -O2 -Wall -Wextra -Werror -Iinclude tests/canary.cpp build/libledgerql.a -lm -o build/canary &
PID_CAN=$!

wait "$PID_PUB"
wait "$PID_CAN"
