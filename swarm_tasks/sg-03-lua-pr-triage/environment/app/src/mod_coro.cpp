#include "luaguard.hpp"

#include <cstddef>
#include <new>
#include <vector>

namespace luaguard {

//  1) Copies TaskEntry by value before lua_resume so re-entrant s:spawn()
//     reallocations of std::vector never invalidate a live reference.
//  2) Keeps every queued/suspended coroutine strongly rooted via luaL_ref
//     until after lua_xmove on completion/error or scheduler __gc.
//  3) Syncs child thread debug hooks from vm->L when changed (e.g. reset_limits)
//     without resetting hookcount on matching hooks.
namespace {

static const char* const kSchedMT = "luaguard.scheduler.v2";

struct TaskEntry {
    int id = 0;
    int ref = LUA_NOREF;
    lua_State* co = nullptr;
};

struct Scheduler {
    int next_id = 1;
    size_t head = 0;
    std::vector<TaskEntry> queue;

    Scheduler() { queue.reserve(8); }

    void maybe_compact() {
        if (head >= queue.size()) {
            queue.clear();
            head = 0;
        } else if (head > 64 && head * 2 >= queue.size()) {
            queue.erase(queue.begin(), queue.begin() + static_cast<std::ptrdiff_t>(head));
            head = 0;
        }
    }
};

static Scheduler* check_sched(lua_State* L, int idx) {
    return static_cast<Scheduler*>(luaL_checkudata(L, idx, kSchedMT));
}

static void sync_coro_hook(lua_State* L, lua_State* co) {
    Vm* vm = get_vm(L);
    lua_State* src = (vm && vm->L) ? vm->L : L;
    lua_Hook h = lua_gethook(src);
    int mask = lua_gethookmask(src);
    int count = lua_gethookcount(src);
    if (lua_gethook(co) != h || lua_gethookmask(co) != mask || lua_gethookcount(co) != count) {
        if (h) {
            lua_sethook(co, h, mask, count);
        } else {
            lua_sethook(co, nullptr, 0, 0);
        }
    }
}

static int l_sched_gc(lua_State* L) {
    Scheduler* s = check_sched(L, 1);
    for (size_t i = s->head; i < s->queue.size(); ++i) {
        if (s->queue[i].ref != LUA_NOREF) {
            luaL_unref(L, LUA_REGISTRYINDEX, s->queue[i].ref);
            s->queue[i].ref = LUA_NOREF;
        }
    }
    s->queue.clear();
    s->head = 0;
    s->~Scheduler();
    return 0;
}

static int l_spawn(lua_State* L) {
    Scheduler* s = check_sched(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);

    lua_State* co = lua_newthread(L);
    sync_coro_hook(L, co);
    lua_pushvalue(L, 2);
    lua_xmove(L, co, 1);
    int ref = luaL_ref(L, LUA_REGISTRYINDEX);

    int id = s->next_id++;
    s->queue.push_back(TaskEntry{id, ref, co});
    lua_pushinteger(L, id);
    return 1;
}

static int l_pending(lua_State* L) {
    Scheduler* s = check_sched(L, 1);
    size_t n = (s->queue.size() >= s->head) ? (s->queue.size() - s->head) : 0;
    lua_pushinteger(L, static_cast<lua_Integer>(n));
    return 1;
}

static int l_step(lua_State* L) {
    Scheduler* s = check_sched(L, 1);
    if (s->head >= s->queue.size()) {
        s->queue.clear();
        s->head = 0;
        lua_pushnil(L);
        return 1;
    }

    // Copy by value so re-entrant s:spawn() inside lua_resume cannot dangle entry.
    TaskEntry entry = s->queue[s->head++];
    sync_coro_hook(L, entry.co);

    int nres = 0;
    int rc = lua_resume(entry.co, L, 0, &nres);
    if (rc == LUA_YIELD) {
        s->queue.push_back(entry);
        s->maybe_compact();
        lua_pushboolean(L, 1);
        lua_pushinteger(L, entry.id);
        luaL_checkstack(L, nres + 4, "coro yield transfer overflow");
        lua_xmove(entry.co, L, nres);
        return 2 + nres;
    }

    s->maybe_compact();
    if (rc == LUA_OK) {
        lua_pushboolean(L, 1);
        lua_pushinteger(L, entry.id);
        luaL_checkstack(L, nres + 4, "coro return transfer overflow");
        lua_xmove(entry.co, L, nres);
        if (entry.ref != LUA_NOREF) {
            luaL_unref(L, LUA_REGISTRYINDEX, entry.ref);
            entry.ref = LUA_NOREF;
        }
        return 2 + nres;
    }

    lua_pushboolean(L, 0);
    lua_pushinteger(L, entry.id);
    lua_xmove(entry.co, L, 1);
    if (entry.ref != LUA_NOREF) {
        luaL_unref(L, LUA_REGISTRYINDEX, entry.ref);
        entry.ref = LUA_NOREF;
    }
    return 3;
}

static int l_run_all(lua_State* L) {
    Scheduler* s = check_sched(L, 1);
    lua_Integer max_steps = luaL_optinteger(L, 2, 10000);
    lua_newtable(L);
    int out_idx = lua_gettop(L);
    lua_Integer out_len = 0;

    for (lua_Integer step = 0; step < max_steps && s->head < s->queue.size(); ++step) {
        // Copy by value so re-entrant s:spawn() inside lua_resume cannot dangle entry.
        TaskEntry entry = s->queue[s->head++];
        sync_coro_hook(L, entry.co);

        int nres = 0;
        int rc = lua_resume(entry.co, L, 0, &nres);
        if (rc == LUA_YIELD) {
            if (nres > 0) lua_pop(entry.co, nres);
            s->queue.push_back(entry);
            s->maybe_compact();
            continue;
        }

        lua_newtable(L);
        lua_pushinteger(L, entry.id);
        lua_setfield(L, -2, "id");
        if (rc == LUA_OK) {
            lua_pushboolean(L, 1);
            lua_setfield(L, -2, "ok");
            lua_newtable(L);
            luaL_checkstack(L, nres + 4, "coro run_all values overflow");
            lua_xmove(entry.co, L, nres);
            for (int i = nres; i >= 1; --i) {
                lua_rawseti(L, -(i + 1), i);
            }
            lua_setfield(L, -2, "values");
        } else {
            lua_pushboolean(L, 0);
            lua_setfield(L, -2, "ok");
            lua_xmove(entry.co, L, 1);
            lua_setfield(L, -2, "error");
        }
        if (entry.ref != LUA_NOREF) {
            luaL_unref(L, LUA_REGISTRYINDEX, entry.ref);
            entry.ref = LUA_NOREF;
        }
        s->maybe_compact();
        lua_rawseti(L, out_idx, ++out_len);
    }

    s->maybe_compact();
    return 1;
}

static int l_new_scheduler(lua_State* L) {
    void* mem = lua_newuserdata(L, sizeof(Scheduler));
    new (mem) Scheduler();
    if (luaL_newmetatable(L, kSchedMT)) {
        lua_pushcfunction(L, l_sched_gc);
        lua_setfield(L, -2, "__gc");
        lua_newtable(L);
        lua_pushcfunction(L, l_spawn);   lua_setfield(L, -2, "spawn");
        lua_pushcfunction(L, l_step);    lua_setfield(L, -2, "step");
        lua_pushcfunction(L, l_run_all); lua_setfield(L, -2, "run_all");
        lua_pushcfunction(L, l_pending); lua_setfield(L, -2, "pending");
        lua_setfield(L, -2, "__index");
    }
    lua_setmetatable(L, -2);
    return 1;
}

}  // namespace

void coro_register(lua_State* L) {
    lua_pushcfunction(L, l_new_scheduler);
    lua_setfield(L, -2, "new_scheduler");
}

}  // namespace luaguard
