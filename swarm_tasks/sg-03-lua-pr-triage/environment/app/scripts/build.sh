#!/usr/bin/env bash
set -euo pipefail

mkdir -p build build/lua_obj build/obj

# 1. Incrementally build vendored Lua 5.4.7 static library (liblua54.a).
LUA_CHANGED=0
for src in vendor/lua/*.c; do
    obj="build/lua_obj/$(basename "${src%.c}").o"
    if [ ! -f "$obj" ] || [ "$src" -nt "$obj" ]; then
        gcc -O2 -std=c11 -DLUA_USE_POSIX -w -c "$src" -o "$obj"
        LUA_CHANGED=1
    fi
done
if [ ! -f build/liblua54.a ] || [ "$LUA_CHANGED" -eq 1 ]; then
    ar rcs build/liblua54.a build/lua_obj/*.o
fi

# 2. Incrementally compile the 6 luaguard modules + host into libluaguard.a.
CXXFLAGS=(-std=c++17 -O2 -Wall -Wextra -Werror -Isrc -Ivendor/lua)
LG_CHANGED=0
OBJS=()
for src in src/vm_host.cpp src/mod_budget.cpp src/mod_table.cpp src/mod_utf8.cpp src/mod_coro.cpp src/mod_codec.cpp src/mod_sandbox.cpp; do
    obj="build/obj/$(basename "${src%.cpp}").o"
    if [ ! -f "$obj" ] || [ "$src" -nt "$obj" ] || [ src/luaguard.hpp -nt "$obj" ]; then
        g++ "${CXXFLAGS[@]}" -c "$src" -o "$obj"
        LG_CHANGED=1
    fi
    OBJS+=("$obj")
done
if [ ! -f build/libluaguard.a ] || [ "$LG_CHANGED" -eq 1 ]; then
    ar rcs build/libluaguard.a "${OBJS[@]}"
fi

# 3. Link public and canary test runners.
if [ ! -f build/public ] || [ "$LUA_CHANGED" -eq 1 ] || [ "$LG_CHANGED" -eq 1 ] || [ tests/public.cpp -nt build/public ]; then
    g++ "${CXXFLAGS[@]}" tests/public.cpp build/libluaguard.a build/liblua54.a -lm -ldl -o build/public
fi
if [ ! -f build/canary ] || [ "$LUA_CHANGED" -eq 1 ] || [ "$LG_CHANGED" -eq 1 ] || [ tests/canary.cpp -nt build/canary ]; then
    g++ "${CXXFLAGS[@]}" tests/canary.cpp build/libluaguard.a build/liblua54.a -lm -ldl -o build/canary
fi
echo "[build] OK"
