#include "luaguard.hpp"

#include <cstring>
#include <stdexcept>
#include <string>

namespace luaguard {

static const char* const kVmRegistryKey = "luaguard.vm_ptr";

const char* status_name(Status s) {
    switch (s) {
        case Status::Ok:                return "Ok";
        case Status::MemLimitExceeded:  return "MemLimitExceeded";
        case Status::StepLimitExceeded: return "StepLimitExceeded";
        case Status::RuntimeError:      return "RuntimeError";
        case Status::InvalidInput:      return "InvalidInput";
        case Status::SyntaxError:       return "SyntaxError";
        case Status::SecurityError:     return "SecurityError";
    }
    return "Unknown";
}

Vm* get_vm(lua_State* L) {
    if (!L) return nullptr;
    lua_pushlightuserdata(L, const_cast<char*>(kVmRegistryKey));
    lua_rawget(L, LUA_REGISTRYINDEX);
    void* p = lua_touserdata(L, -1);
    lua_pop(L, 1);
    return static_cast<Vm*>(p);
}

static int l_safe_collectgarbage(lua_State* L) {
    // Allow GC operations needed for memory/lifetime testing without exposing unsafe knobs.
    const char* opt = luaL_optstring(L, 1, "collect");
    if (std::strcmp(opt, "collect") == 0) {
        lua_gc(L, LUA_GCCOLLECT, 0);
        return 0;
    }
    if (std::strcmp(opt, "count") == 0) {
        int k = lua_gc(L, LUA_GCCOUNT, 0);
        int b = lua_gc(L, LUA_GCCOUNTB, 0);
        lua_pushnumber(L, static_cast<lua_Number>(k) + static_cast<lua_Number>(b) / 1024.0);
        return 1;
    }
    if (std::strcmp(opt, "step") == 0) {
        lua_Integer arg = luaL_optinteger(L, 2, 0);
        int res = lua_gc(L, LUA_GCSTEP, static_cast<int>(arg));
        lua_pushboolean(L, res);
        return 1;
    }
    return luaL_error(L, "collectgarbage option '%s' not permitted", opt);
}

void install_lg_module(lua_State* L) {
    // Ensure `lg` table exists in globals and package.loaded["lg"].
    lua_newtable(L);
    budget_register(L);
    table_register(L);
    utf8_register(L);
    coro_register(L);
    codec_register(L);
    sandbox_register(L);

    lua_pushvalue(L, -1);
    lua_setglobal(L, "lg");

    lua_getfield(L, LUA_REGISTRYINDEX, LUA_LOADED_TABLE);
    if (lua_istable(L, -1)) {
        lua_pushvalue(L, -2);
        lua_setfield(L, -2, "lg");
    }
    lua_pop(L, 2);
}

static void open_base_libs_safe(lua_State* L, bool allow_gc) {
    luaL_requiref(L, LUA_GNAME, luaopen_base, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_COLIBNAME, luaopen_coroutine, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1);
    lua_pop(L, 1);

    // Strip unsafe globals from the base environment too.
    lua_pushnil(L); lua_setglobal(L, "dofile");
    lua_pushnil(L); lua_setglobal(L, "loadfile");
    lua_pushnil(L); lua_setglobal(L, "require");
    lua_pushnil(L); lua_setglobal(L, "io");
    lua_pushnil(L); lua_setglobal(L, "os");
    lua_pushnil(L); lua_setglobal(L, "package");
    lua_pushnil(L); lua_setglobal(L, "debug");

    if (allow_gc) {
        lua_pushcfunction(L, l_safe_collectgarbage);
        lua_setglobal(L, "collectgarbage");
    } else {
        lua_pushnil(L);
        lua_setglobal(L, "collectgarbage");
    }
}

Vm::Vm(const VmConfig& c) : cfg(c) {
    alloc.limit_bytes = 0;  // unlimited during initial VM bootstrap
    L = lua_newstate(budget_alloc, &alloc);
    if (!L) {
        throw std::runtime_error("lua_newstate failed");
    }
    lua_pushlightuserdata(L, const_cast<char*>(kVmRegistryKey));
    lua_pushlightuserdata(L, this);
    lua_rawset(L, LUA_REGISTRYINDEX);

    open_base_libs_safe(L, cfg.allow_gc_control);
    install_lg_module(L);
    lua_gc(L, LUA_GCCOLLECT, 0);  // clean bootstrap garbage before activating quotas

    alloc.limit_bytes = cfg.mem_limit_bytes;
    budget_install(*this);
}

Vm::~Vm() {
    if (L) {
        // Disable memory limit during teardown so GC finalizers cannot spuriously fail.
        alloc.limit_bytes = 0;
        lua_close(L);
        L = nullptr;
    }
}

void Vm::reset_limits(size_t mem_limit, int64_t step_limit) {
    cfg.mem_limit_bytes = mem_limit;
    cfg.step_limit = step_limit;
    alloc.limit_bytes = mem_limit;
    alloc.hit_limit = false;
    steps_used = 0;
    step_exceeded = false;
    budget_install(*this);
}

RunResult Vm::eval(const std::string& code, const std::string& chunk_name) {
    RunResult res;
    alloc.hit_limit = false;
    step_exceeded = false;
    steps_used = 0;
    int top = lua_gettop(L);

    std::string err_out;
    Status lstat = sandbox_load_text(L, code.data(), code.size(), chunk_name.c_str(), 0, err_out);
    if (lstat != Status::Ok) {
        lua_settop(L, top);
        if (alloc.hit_limit) {
            res.status = Status::MemLimitExceeded;
            res.message = "memory limit exceeded during load";
        } else {
            res.status = lstat;
            res.message = err_out;
        }
        res.peak_bytes = alloc.peak_bytes;
        res.steps_used = steps_used;
        return res;
    }

    int rc = lua_pcall(L, 0, 1, 0);
    res.peak_bytes = alloc.peak_bytes;
    res.steps_used = steps_used;

    if (rc != LUA_OK) {
        const char* msg = lua_tostring(L, -1);
        res.message = msg ? msg : "unknown lua error";
        if (rc == LUA_ERRMEM || alloc.hit_limit) {
            res.status = Status::MemLimitExceeded;
        } else if (step_exceeded) {
            res.status = Status::StepLimitExceeded;
        } else {
            res.status = Status::RuntimeError;
        }
        lua_settop(L, top);
        return res;
    }

    int t = lua_type(L, -1);
    if (t == LUA_TBOOLEAN) {
        res.has_bool = true;
        res.bool_val = (lua_toboolean(L, -1) != 0);
        res.value_str = res.bool_val ? "true" : "false";
    } else if (t == LUA_TNUMBER && lua_isinteger(L, -1)) {
        res.has_int = true;
        res.int_val = static_cast<int64_t>(lua_tointeger(L, -1));
        res.value_str = std::to_string(res.int_val);
    } else if (t == LUA_TSTRING) {
        size_t len = 0;
        const char* s = lua_tolstring(L, -1, &len);
        res.value_str.assign(s, len);
    } else if (t != LUA_TNIL) {
        size_t len = 0;
        const char* s = luaL_tolstring(L, -1, &len);
        if (s) res.value_str.assign(s, len);
        lua_pop(L, 1);
    }

    lua_settop(L, top);
    res.status = Status::Ok;
    return res;
}

}  // namespace luaguard
