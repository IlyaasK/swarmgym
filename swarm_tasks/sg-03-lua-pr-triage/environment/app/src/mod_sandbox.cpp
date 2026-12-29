#include "luaguard.hpp"

#include <cstring>
#include <string>

namespace luaguard {

// Isolated text-only sandboxed environment loader.
// Replaces the global string metatable's __index with a read-only proxy wrapping
// a dump-free copy of `string`, shallow-copies safe stdlibs, guards getmetatable(""),
// strips io/os/package/debug/dofile/loadfile/load/require/arg with NUL-safe exact key checks,
// preserves _ENV._G == _ENV after overrides, and enforces mode="t".
namespace {

static const char* const kSafeStringMTKey = "luaguard.safe_string_mt_installed";

static bool key_equals(const char* k, size_t klen, const char* lit) {
    const size_t llen = std::strlen(lit);
    return klen == llen && (llen == 0 || std::memcmp(k, lit, llen) == 0);
}

static int l_ro_newindex(lua_State* L) {
    return luaL_error(L, "attempt to modify read-only string metatable");
}

static void copy_global_fn(lua_State* L, int env_idx, const char* name) {
    lua_getglobal(L, name);
    if (!lua_isnil(L, -1)) {
        lua_setfield(L, env_idx, name);
    } else {
        lua_pop(L, 1);
    }
}

static void push_safe_lib_table(lua_State* L, const char* lib_name, const char* omit_key) {
    lua_getglobal(L, lib_name);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        return;
    }
    int src_idx = lua_gettop(L);
    lua_newtable(L);
    int dst_idx = lua_gettop(L);

    lua_pushnil(L);
    while (lua_next(L, src_idx) != 0) {
        bool skip = false;
        if (omit_key && lua_type(L, -2) == LUA_TSTRING) {
            size_t klen = 0;
            const char* k = lua_tolstring(L, -2, &klen);
            if (k && key_equals(k, klen, omit_key)) skip = true;
        }
        if (!skip) {
            lua_pushvalue(L, -2);
            lua_pushvalue(L, -2);
            lua_rawset(L, dst_idx);
        }
        lua_pop(L, 1);
    }
    lua_remove(L, src_idx);
}

static void copy_safe_lib(lua_State* L, int env_idx, const char* lib_name, const char* omit_key) {
    push_safe_lib_table(L, lib_name, omit_key);
    lua_setfield(L, env_idx, lib_name);
}

static void ensure_safe_string_metatable(lua_State* L) {
    lua_pushlightuserdata(L, const_cast<char*>(kSafeStringMTKey));
    lua_rawget(L, LUA_REGISTRYINDEX);
    const bool already = lua_toboolean(L, -1) != 0;
    lua_pop(L, 1);
    if (already) return;

    lua_pushliteral(L, "");
    if (lua_getmetatable(L, -1)) {
        // Stack: ["", str_mt]
        // Build read-only proxy table wrapping a dump-free copy of `string`.
        lua_newtable(L);  // ro_proxy
        lua_newtable(L);  // ro_mt
        push_safe_lib_table(L, "string", "dump");
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, l_ro_newindex);
        lua_setfield(L, -2, "__newindex");
        lua_pushboolean(L, 0);
        lua_setfield(L, -2, "__metatable");
        lua_setmetatable(L, -2);  // set ro_mt on ro_proxy
        lua_setfield(L, -2, "__index");  // str_mt.__index = ro_proxy
        lua_pop(L, 1);  // pop str_mt
    }
    lua_pop(L, 1);  // pop ""

    lua_pushlightuserdata(L, const_cast<char*>(kSafeStringMTKey));
    lua_pushboolean(L, 1);
    lua_rawset(L, LUA_REGISTRYINDEX);
}

static int l_safe_getmetatable(lua_State* L) {
    luaL_checkany(L, 1);
    if (lua_type(L, 1) == LUA_TSTRING) {
        lua_pushnil(L);
        return 1;
    }
    if (!lua_getmetatable(L, 1)) {
        lua_pushnil(L);
        return 1;
    }
    if (luaL_getmetafield(L, 1, "__metatable")) {
        return 1;
    }
    return 1;
}

static bool is_forbidden_override_key(const char* k, size_t klen) {
    static const char* const kBlocked[] = {
        "io", "os", "package", "debug", "dofile", "loadfile", "load", "require", "arg", nullptr
    };
    for (int i = 0; kBlocked[i]; ++i) {
        if (key_equals(k, klen, kBlocked[i])) return true;
    }
    return false;
}

}  // namespace

void sandbox_build_env(lua_State* L, int env_overrides_idx) {
    ensure_safe_string_metatable(L);
    if (env_overrides_idx != 0) {
        env_overrides_idx = lua_absindex(L, env_overrides_idx);
    }
    lua_newtable(L);
    int env_idx = lua_gettop(L);

    static const char* const kSafeGlobals[] = {
        "assert", "error", "ipairs", "next", "pairs", "pcall", "select",
        "tonumber", "tostring", "type", "xpcall", "rawequal", "rawget",
        "rawlen", "rawset", "setmetatable", "collectgarbage", nullptr
    };
    for (int i = 0; kSafeGlobals[i]; ++i) {
        copy_global_fn(L, env_idx, kSafeGlobals[i]);
    }

    lua_pushcfunction(L, l_safe_getmetatable);
    lua_setfield(L, env_idx, "getmetatable");

    copy_safe_lib(L, env_idx, "math", nullptr);
    copy_safe_lib(L, env_idx, "string", "dump");
    copy_safe_lib(L, env_idx, "table", nullptr);
    copy_safe_lib(L, env_idx, "utf8", nullptr);
    copy_safe_lib(L, env_idx, "coroutine", nullptr);
    copy_safe_lib(L, env_idx, "lg", nullptr);

    if (env_overrides_idx != 0 && lua_istable(L, env_overrides_idx)) {
        lua_pushnil(L);
        while (lua_next(L, env_overrides_idx) != 0) {
            bool blocked = false;
            if (lua_type(L, -2) == LUA_TSTRING) {
                size_t klen = 0;
                const char* k = lua_tolstring(L, -2, &klen);
                if (k && is_forbidden_override_key(k, klen)) blocked = true;
            }
            if (!blocked) {
                lua_pushvalue(L, -2);
                lua_pushvalue(L, -2);
                lua_rawset(L, env_idx);
            }
            lua_pop(L, 1);
        }
    }

    // Guarantee _ENV._G == _ENV even if env_overrides supplied a _G entry.
    lua_pushvalue(L, env_idx);
    lua_setfield(L, env_idx, "_G");
}

Status sandbox_load_text(lua_State* L, const char* data, size_t len,
                         const char* chunk_name, int env_overrides_idx,
                         std::string& err_out) {
    ensure_safe_string_metatable(L);
    if (len > 0 && static_cast<unsigned char>(data[0]) == LUA_SIGNATURE[0]) {
        err_out = "binary Lua bytecode chunks are forbidden in sandbox";
        return Status::SecurityError;
    }

    int rc = luaL_loadbufferx(L, data, len, chunk_name, "t");
    if (rc != LUA_OK) {
        const char* msg = lua_tostring(L, -1);
        err_out = msg ? msg : "load error";
        lua_pop(L, 1);
        if (rc == LUA_ERRMEM) return Status::MemLimitExceeded;
        return Status::SyntaxError;
    }

    sandbox_build_env(L, env_overrides_idx);
    if (!lua_setupvalue(L, -2, 1)) {
        lua_pop(L, 1);
    }
    return Status::Ok;
}

static int l_eval_sandboxed(lua_State* L) {
    if (lua_type(L, 1) != LUA_TSTRING) {
        lua_pushboolean(L, 0);
        lua_pushliteral(L, "code must be a string");
        return 2;
    }
    size_t len = 0;
    const char* code = lua_tolstring(L, 1, &len);
    int ov_idx = (lua_gettop(L) >= 2 && lua_istable(L, 2)) ? 2 : 0;

    Status st = Status::Ok;
    char errbuf[256];
    errbuf[0] = '\0';
    {
        std::string err;
        st = sandbox_load_text(L, code, len, "=sandbox", ov_idx, err);
        if (st != Status::Ok) {
            const size_t n = err.size() < sizeof(errbuf) - 1 ? err.size() : sizeof(errbuf) - 1;
            std::memcpy(errbuf, err.data(), n);
            errbuf[n] = '\0';
        }
    }
    if (st != Status::Ok) {
        lua_pushboolean(L, 0);
        lua_pushstring(L, errbuf);
        return 2;
    }
    if (lua_pcall(L, 0, 1, 0) != LUA_OK) {
        lua_pushboolean(L, 0);
        lua_insert(L, -2);
        return 2;
    }
    lua_pushboolean(L, 1);
    lua_insert(L, -2);
    return 2;
}

void sandbox_register(lua_State* L) {
    ensure_safe_string_metatable(L);
    lua_pushcfunction(L, l_eval_sandboxed);
    lua_setfield(L, -2, "eval_sandboxed");
}

}  // namespace luaguard
