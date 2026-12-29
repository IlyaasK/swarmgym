#include "luaguard.hpp"

#include <cstdint>

namespace luaguard {

//  1) l_frozen_pairs captures the private backing table in a C closure upvalue
//     and returns (closure, proxy, nil) so the mutable backing table never escapes.
//  2) l_is_frozen checks exact metatable pointer equality via lua_rawequal against
//     the private registry metatable instead of comparing __metatable string tags.
//  3) cpp_deep_eq does not short-circuit pa == pb, so tables containing NaN compare
//     false even against themselves while cyclic graphs still terminate coinductively.
//  4) Uses Lua tables for traversal/memo/seen state so zero C++ heap containers live
//     across any Lua C-API error or OOM longjmp.
namespace {

static const char* const kFrozenTag = "luaguard.frozen";
static const char* const kBackingRegKey = "luaguard.frozen_backing_map";
static const char* const kProxyMTRegKey = "luaguard.frozen_proxy_mt";

void push_backing_map(lua_State* L) {
    lua_pushlightuserdata(L, const_cast<char*>(kBackingRegKey));
    lua_rawget(L, LUA_REGISTRYINDEX);
    if (lua_istable(L, -1)) return;
    lua_pop(L, 1);

    lua_newtable(L);
    lua_newtable(L);
    lua_pushliteral(L, "k");
    lua_setfield(L, -2, "__mode");
    lua_setmetatable(L, -2);

    lua_pushlightuserdata(L, const_cast<char*>(kBackingRegKey));
    lua_pushvalue(L, -2);
    lua_rawset(L, LUA_REGISTRYINDEX);
}

bool push_unwrapped_backing(lua_State* L, int idx) {
    idx = lua_absindex(L, idx);
    if (!lua_istable(L, idx)) return false;
    push_backing_map(L);
    lua_pushvalue(L, idx);
    lua_rawget(L, -2);
    bool is_proxy = lua_istable(L, -1);
    lua_remove(L, -2);
    if (!is_proxy) {
        lua_pop(L, 1);
        return false;
    }
    return true;
}

int l_frozen_index(lua_State* L) {
    if (!push_unwrapped_backing(L, 1)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushvalue(L, 2);
    lua_rawget(L, -2);
    return 1;
}

int l_frozen_newindex(lua_State* L) {
    return luaL_error(L, "attempt to modify frozen table");
}

int l_frozen_len(lua_State* L) {
    if (!push_unwrapped_backing(L, 1)) {
        lua_pushinteger(L, 0);
        return 1;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(lua_rawlen(L, -1)));
    return 1;
}

int l_frozen_next_closure(lua_State* L) {
    // Upvalue 1 holds the private backing table; arg 1 is proxy (ignored/not mutated),
    // arg 2 is the previous control key.
    lua_settop(L, 2);
    if (lua_next(L, lua_upvalueindex(1)) != 0) {
        return 2;
    }
    lua_pushnil(L);
    return 1;
}

int l_frozen_pairs(lua_State* L) {
    if (!push_unwrapped_backing(L, 1)) {
        return luaL_error(L, "invalid frozen table");
    }
    // Stack: [proxy, ..., backing]. Capture backing as upvalue 1 of the closure.
    lua_pushcclosure(L, l_frozen_next_closure, 1);
    lua_pushvalue(L, 1);  // state = immutable proxy, never backing table
    lua_pushnil(L);       // initial control key
    return 3;
}

void push_proxy_pair(lua_State* L) {
    lua_newtable(L);  // proxy
    lua_newtable(L);  // backing

    push_backing_map(L);
    lua_pushvalue(L, -3);
    lua_pushvalue(L, -3);
    lua_rawset(L, -3);
    lua_pop(L, 1);

    lua_pushlightuserdata(L, const_cast<char*>(kProxyMTRegKey));
    lua_rawget(L, LUA_REGISTRYINDEX);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushcfunction(L, l_frozen_index);    lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, l_frozen_newindex); lua_setfield(L, -2, "__newindex");
        lua_pushcfunction(L, l_frozen_len);      lua_setfield(L, -2, "__len");
        lua_pushcfunction(L, l_frozen_pairs);    lua_setfield(L, -2, "__pairs");
        lua_pushstring(L, kFrozenTag);           lua_setfield(L, -2, "__metatable");
        lua_pushlightuserdata(L, const_cast<char*>(kProxyMTRegKey));
        lua_pushvalue(L, -2);
        lua_rawset(L, LUA_REGISTRYINDEX);
    }
    lua_setmetatable(L, -3);
}

size_t raw_table_count(lua_State* L, int idx) {
    idx = lua_absindex(L, idx);
    luaL_checkstack(L, 4, "table count overflow");
    size_t n = 0;
    lua_pushnil(L);
    while (lua_next(L, idx) != 0) {
        n++;
        lua_pop(L, 1);
    }
    return n;
}

bool primitive_eq(lua_State* L, int ia, int ib) {
    int ta = lua_type(L, ia);
    int tb = lua_type(L, ib);
    if (ta != tb) return false;
    switch (ta) {
        case LUA_TNIL:
            return true;
        case LUA_TBOOLEAN:
            return lua_toboolean(L, ia) == lua_toboolean(L, ib);
        case LUA_TNUMBER:
            if (lua_isinteger(L, ia) != lua_isinteger(L, ib)) return false;
            if (lua_isinteger(L, ia)) return lua_tointeger(L, ia) == lua_tointeger(L, ib);
            return lua_tonumber(L, ia) == lua_tonumber(L, ib);
        case LUA_TSTRING: {
            size_t la = 0, lb = 0;
            const char* sa = lua_tolstring(L, ia, &la);
            const char* sb = lua_tolstring(L, ib, &lb);
            if (la != lb) return false;
            return la == 0 || std::char_traits<char>::compare(sa, sb, la) == 0;
        }
        default:
            return lua_rawequal(L, ia, ib) != 0;
    }
}

void push_effective_table(lua_State* L, int idx) {
    if (!push_unwrapped_backing(L, idx)) {
        lua_pushvalue(L, idx);
    }
}

}  // namespace

bool cpp_deep_eq(lua_State* L, int idx_a, int idx_b) {
    idx_a = lua_absindex(L, idx_a);
    idx_b = lua_absindex(L, idx_b);

    int ta = lua_type(L, idx_a);
    int tb = lua_type(L, idx_b);
    if (ta != tb) return false;
    if (ta != LUA_TTABLE) return primitive_eq(L, idx_a, idx_b);

    int base_top = lua_gettop(L);
    luaL_checkstack(L, 14, "deep_eq stack overflow");

    lua_newtable(L);
    int seen_tbl = base_top + 1;
    lua_newtable(L);
    int stack_a = base_top + 2;
    lua_newtable(L);
    int stack_b = base_top + 3;

    int sp = 1;
    push_effective_table(L, idx_a);
    lua_rawseti(L, stack_a, sp);
    push_effective_table(L, idx_b);
    lua_rawseti(L, stack_b, sp);

    bool equal = true;
    while (sp > 0 && equal) {
        luaL_checkstack(L, 12, "deep_eq loop stack overflow");
        lua_rawgeti(L, stack_a, sp);
        lua_rawgeti(L, stack_b, sp);
        lua_pushnil(L); lua_rawseti(L, stack_a, sp);
        lua_pushnil(L); lua_rawseti(L, stack_b, sp);
        sp--;

        int cur_a = lua_gettop(L) - 1;
        int cur_b = lua_gettop(L);

        const void* pa = lua_topointer(L, cur_a);
        const void* pb = lua_topointer(L, cur_b);
        uintptr_t ua = reinterpret_cast<uintptr_t>(pa);
        uintptr_t ub = reinterpret_cast<uintptr_t>(pb);
        const void* k1 = (ua < ub) ? pa : pb;
        const void* k2 = (ua < ub) ? pb : pa;

        // Coinductive seen check WITHOUT short-circuiting pa == pb on first visit,
        // so tables containing NaN compare false even against themselves.
        lua_pushlightuserdata(L, const_cast<void*>(k1));
        lua_rawget(L, seen_tbl);
        if (lua_istable(L, -1)) {
            lua_pushlightuserdata(L, const_cast<void*>(k2));
            lua_rawget(L, -2);
            bool already = lua_toboolean(L, -1) != 0;
            lua_pop(L, 1);
            if (already) {
                lua_pop(L, 3);  // sub, cur_a, cur_b
                continue;
            }
            lua_pushlightuserdata(L, const_cast<void*>(k2));
            lua_pushboolean(L, 1);
            lua_rawset(L, -3);
            lua_pop(L, 1);  // sub
        } else {
            lua_pop(L, 1);  // nil
            lua_newtable(L);
            lua_pushlightuserdata(L, const_cast<void*>(k2));
            lua_pushboolean(L, 1);
            lua_rawset(L, -3);
            lua_pushlightuserdata(L, const_cast<void*>(k1));
            lua_pushvalue(L, -2);
            lua_rawset(L, seen_tbl);
            lua_pop(L, 1);  // sub
        }

        if (raw_table_count(L, cur_a) != raw_table_count(L, cur_b)) {
            equal = false;
            lua_pop(L, 2);
            break;
        }

        lua_pushnil(L);
        while (lua_next(L, cur_a) != 0) {
            lua_pushvalue(L, -2);
            lua_rawget(L, cur_b);
            int va_idx = lua_gettop(L) - 1;
            int vb_idx = lua_gettop(L);
            int tva = lua_type(L, va_idx);
            int tvb = lua_type(L, vb_idx);

            if (tva != tvb) {
                equal = false;
                lua_pop(L, 3);
                break;
            }
            if (tva == LUA_TTABLE) {
                sp++;
                push_effective_table(L, va_idx);
                lua_rawseti(L, stack_a, sp);
                push_effective_table(L, vb_idx);
                lua_rawseti(L, stack_b, sp);
            } else {
                if (!primitive_eq(L, va_idx, vb_idx)) {
                    equal = false;
                    lua_pop(L, 3);
                    break;
                }
            }
            lua_pop(L, 2);
        }
        lua_pop(L, 2);
    }

    lua_settop(L, base_top);
    return equal;
}

static int l_freeze(lua_State* L) {
    if (lua_gettop(L) < 1) {
        lua_pushnil(L);
        return 1;
    }
    int t = lua_type(L, 1);
    if (t == LUA_TNIL || t == LUA_TBOOLEAN || t == LUA_TNUMBER || t == LUA_TSTRING) {
        lua_settop(L, 1);
        return 1;
    }
    if (t != LUA_TTABLE) {
        return luaL_error(L, "lg.freeze does not support values of type '%s'", lua_typename(L, t));
    }

    int base_top = lua_gettop(L);
    luaL_checkstack(L, 12, "freeze stack overflow");

    lua_newtable(L);
    int memo = base_top + 1;
    lua_newtable(L);
    int work_src = base_top + 2;
    lua_newtable(L);
    int work_dst = base_top + 3;

    auto ensure_node = [&](int src_idx) -> int {
        src_idx = lua_absindex(L, src_idx);
        luaL_checkstack(L, 8, "freeze ensure_node overflow");
        push_effective_table(L, src_idx);
        int eff = lua_gettop(L);

        lua_pushvalue(L, eff);
        lua_rawget(L, memo);
        if (lua_istable(L, -1)) {
            lua_remove(L, eff);
            return -1;
        }
        lua_pop(L, 1);

        push_proxy_pair(L);
        int proxy_idx = lua_gettop(L) - 1;
        int back_idx = lua_gettop(L);

        lua_pushvalue(L, eff);
        lua_pushvalue(L, proxy_idx);
        lua_rawset(L, memo);

        lua_Integer next_i = static_cast<lua_Integer>(lua_rawlen(L, work_src)) + 1;
        lua_pushvalue(L, eff);
        lua_rawseti(L, work_src, next_i);
        lua_pushvalue(L, back_idx);
        lua_rawseti(L, work_dst, next_i);

        lua_pop(L, 1);
        lua_remove(L, eff);
        return static_cast<int>(next_i);
    };

    ensure_node(1);
    int root_proxy_idx = lua_gettop(L);

    lua_Integer cursor = 1;
    while (cursor <= static_cast<lua_Integer>(lua_rawlen(L, work_src))) {
        luaL_checkstack(L, 10, "freeze traversal overflow");
        lua_rawgeti(L, work_src, cursor);
        lua_rawgeti(L, work_dst, cursor);
        int src_t = lua_gettop(L) - 1;
        int dst_t = lua_gettop(L);

        lua_pushnil(L);
        while (lua_next(L, src_t) != 0) {
            int kt = lua_type(L, -2);
            int vt = lua_type(L, -1);

            if (kt == LUA_TFUNCTION || kt == LUA_TUSERDATA || kt == LUA_TTHREAD) {
                return luaL_error(L, "lg.freeze cannot freeze table key of type '%s'", lua_typename(L, kt));
            }
            if (vt == LUA_TFUNCTION || vt == LUA_TUSERDATA || vt == LUA_TTHREAD) {
                return luaL_error(L, "lg.freeze cannot freeze table value of type '%s'", lua_typename(L, vt));
            }

            if (kt == LUA_TTABLE) {
                ensure_node(-2);
            } else {
                lua_pushvalue(L, -2);
            }
            if (vt == LUA_TTABLE) {
                ensure_node(-2);
            } else {
                lua_pushvalue(L, -2);
            }
            lua_rawset(L, dst_t);
            lua_pop(L, 1);
        }
        lua_pop(L, 2);
        cursor++;
    }

    lua_pushvalue(L, root_proxy_idx);
    lua_replace(L, 1);
    lua_settop(L, 1);
    return 1;
}

static int l_is_frozen(lua_State* L) {
    if (lua_gettop(L) < 1 || !lua_istable(L, 1)) {
        lua_pushboolean(L, 0);
        return 1;
    }
    if (!lua_getmetatable(L, 1)) {
        lua_pushboolean(L, 0);
        return 1;
    }
    lua_pushlightuserdata(L, const_cast<char*>(kProxyMTRegKey));
    lua_rawget(L, LUA_REGISTRYINDEX);
    const bool ok = lua_istable(L, -1) && (lua_rawequal(L, -1, -2) != 0);
    lua_pop(L, 2);
    lua_pushboolean(L, ok ? 1 : 0);
    return 1;
}

static int l_deep_eq(lua_State* L) {
    if (lua_gettop(L) < 2) {
        lua_settop(L, 2);
    }
    lua_pushboolean(L, cpp_deep_eq(L, 1, 2) ? 1 : 0);
    return 1;
}

void table_register(lua_State* L) {
    lua_pushcfunction(L, l_freeze);    lua_setfield(L, -2, "freeze");
    lua_pushcfunction(L, l_is_frozen); lua_setfield(L, -2, "is_frozen");
    lua_pushcfunction(L, l_deep_eq);   lua_setfield(L, -2, "deep_eq");
}

}  // namespace luaguard
