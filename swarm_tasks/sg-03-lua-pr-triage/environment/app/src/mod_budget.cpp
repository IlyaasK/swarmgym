#include "luaguard.hpp"

#include <cstdint>
#include <cstdlib>

namespace luaguard {

// Lua 5.4 §4.4: when ptr == nullptr, osize is a Lua type tag, NOT old byte size.
void* budget_alloc(void* ud, void* ptr, size_t osize, size_t nsize) {
    auto* tr = static_cast<AllocTracker*>(ud);
    if (!tr) {
        if (nsize == 0) {
            std::free(ptr);
            return nullptr;
        }
        return std::realloc(ptr, nsize);
    }

    const size_t old_size = (ptr == nullptr) ? 0 : osize;

    if (nsize == 0) {
        tr->free_calls++;
        if (ptr != nullptr) {
            const int64_t os = static_cast<int64_t>(old_size);
            tr->used_bytes = (tr->used_bytes >= os) ? (tr->used_bytes - os) : 0;
            std::free(ptr);
        }
        return nullptr;
    }

    tr->alloc_calls++;
    size_t cur_used = (tr->used_bytes > 0) ? static_cast<size_t>(tr->used_bytes) : 0;
    size_t next_used = cur_used;

    if (nsize > old_size) {
        const size_t delta = nsize - old_size;
        if (tr->limit_bytes > 0 && (delta > tr->limit_bytes || cur_used > tr->limit_bytes - delta)) {
            tr->hit_limit = true;
            return nullptr;
        }
        // Check size_t overflow even when limit_bytes == 0.
        if (delta > static_cast<size_t>(INT64_MAX) || cur_used > static_cast<size_t>(INT64_MAX) - delta) {
            tr->hit_limit = true;
            return nullptr;
        }
        next_used = cur_used + delta;
    } else {
        const size_t delta = old_size - nsize;
        next_used = (cur_used >= delta) ? (cur_used - delta) : 0;
    }

    void* out = std::realloc(ptr, nsize);
    if (out != nullptr) {
        tr->used_bytes = static_cast<int64_t>(next_used);
        if (next_used > tr->peak_bytes) {
            tr->peak_bytes = next_used;
        }
    } else {
        tr->hit_limit = true;
    }
    return out;
}

static constexpr int kHookGranularity = 64;

void budget_hook(lua_State* L, lua_Debug* ar) {
    if (!ar || ar->event != LUA_HOOKCOUNT) return;
    Vm* vm = get_vm(L);
    if (!vm || vm->in_hook) return;
    vm->in_hook = true;
    vm->steps_used += kHookGranularity;
    if (vm->cfg.step_limit > 0 && vm->steps_used > vm->cfg.step_limit) {
        vm->step_exceeded = true;
        vm->in_hook = false;
        luaL_error(L, "instruction step limit exceeded (%I)", static_cast<lua_Integer>(vm->cfg.step_limit));
        return;
    }
    vm->in_hook = false;
}

void budget_install(Vm& vm) {
    if (!vm.L) return;
    if (vm.cfg.step_limit > 0) {
        lua_sethook(vm.L, budget_hook, LUA_MASKCOUNT, kHookGranularity);
    } else {
        lua_sethook(vm.L, nullptr, 0, 0);
    }
}

static int l_mem_used(lua_State* L) {
    Vm* vm = get_vm(L);
    lua_pushinteger(L, vm ? static_cast<lua_Integer>(vm->alloc.used_bytes) : 0);
    return 1;
}

static int l_mem_peak(lua_State* L) {
    Vm* vm = get_vm(L);
    lua_pushinteger(L, vm ? static_cast<lua_Integer>(vm->alloc.peak_bytes) : 0);
    return 1;
}

static int l_mem_limit(lua_State* L) {
    Vm* vm = get_vm(L);
    lua_pushinteger(L, vm ? static_cast<lua_Integer>(vm->alloc.limit_bytes) : 0);
    return 1;
}

static int l_steps_used(lua_State* L) {
    Vm* vm = get_vm(L);
    lua_pushinteger(L, vm ? static_cast<lua_Integer>(vm->steps_used) : 0);
    return 1;
}

void budget_register(lua_State* L) {
    lua_pushcfunction(L, l_mem_used);   lua_setfield(L, -2, "mem_used");
    lua_pushcfunction(L, l_mem_peak);   lua_setfield(L, -2, "mem_peak");
    lua_pushcfunction(L, l_mem_limit);  lua_setfield(L, -2, "mem_limit");
    lua_pushcfunction(L, l_steps_used); lua_setfield(L, -2, "steps_used");
}

}  // namespace luaguard
