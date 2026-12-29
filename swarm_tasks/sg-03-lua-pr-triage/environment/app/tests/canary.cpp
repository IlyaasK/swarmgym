#include "luaguard.hpp"

#include <cstdio>
#include <cstring>
#include <string>

using namespace luaguard;

static int g_passed = 0;
static int g_failed = 0;

static void check(bool cond, const char* name) {
    if (cond) {
        g_passed++;
        std::printf("  [PASS] %s\n", name);
    } else {
        g_failed++;
        std::printf("  [FAIL] %s\n", name);
    }
}

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--module") == 0) only = argv[i + 1];
    }
    auto want = [&](const char* m) { return only.empty() || only == m; };

    if (want("budget")) {
        VmConfig cfg;
        cfg.mem_limit_bytes = 131072;
        cfg.step_limit = 50000;
        Vm vm(cfg);
        auto r_mem = vm.eval("local big = string.rep('X', 150000); return #big");
        Vm vm2(cfg);
        auto r_step = vm2.eval("local x = 0; for i = 1, 2000000 do x = x + 1 end; return x");
        check(r_mem.status == Status::MemLimitExceeded && r_step.status == Status::StepLimitExceeded,
              "canary.budget_limits");
    }

    if (want("table")) {
        Vm vm;
        auto r = vm.eval(R"(
            local a = { x = 1, y = { 2, 3 } }
            a.self = a
            local b = { y = { 2, 3 }, x = 1 }
            b.self = b
            local fa = lg.freeze(a)
            a.x = 999
            local ok_write = pcall(function() fa.x = 42 end)
            return lg.is_frozen(fa) and not ok_write and fa.x == 1 and lg.deep_eq(fa, b) and not lg.deep_eq(1, 1.0)
        )");
        check(r.status == Status::Ok && r.has_bool && r.bool_val, "canary.table_freeze_and_eq");
    }

    if (want("utf8")) {
        Vm vm;
        auto r = vm.eval(R"(
            local m1 = lg.glob_match("foo/*/bar?.lua", "foo/a/b/bar1.lua")
            local m2 = not lg.glob_match("a*a*a*a*a*b", string.rep("a", 200))
            local s, ok = lg.utf8_clean("ok\xc3\xa9\xff")
            local s2, ok2 = lg.utf8_clean("caf\xc3\xa9")
            return m1 and m2 and (not ok) and ok2 and s == "ok\xc3\xa9\xef\xbf\xbd" and s2 == "caf\xc3\xa9"
        )");
        check(r.status == Status::Ok && r.has_bool && r.bool_val, "canary.utf8_glob_and_clean");
    }

    if (want("coro")) {
        Vm vm;
        auto r = vm.eval(R"(
            local s = lg.new_scheduler()
            s:spawn(function()
                coroutine.yield(10)
                coroutine.yield(20)
                return 30
            end)
            s:spawn(function()
                coroutine.yield("a")
                return "b"
            end)
            local res = s:run_all(50)
            return #res == 2 and res[1].ok and res[2].ok and
                   (res[1].values[1] == "b" or res[2].values[1] == "b") and
                   (res[1].values[1] == 30 or res[2].values[1] == 30)
        )");
        check(r.status == Status::Ok && r.has_bool && r.bool_val, "canary.coro_cooperative");
    }

    if (want("codec")) {
        Vm vm;
        auto r = vm.eval(R"(
            local enc = lg.encode({ b = 2, a = { 10, 20, -3 }, ok = true, z = 1.5 })
            if enc ~= '{"a":[10,20,-3],"b":2,"ok":true,"z":1.5}' then return false end
            local dec = lg.decode(enc)
            return dec.a[1] == 10 and dec.a[3] == -3 and dec.b == 2 and dec.ok == true and dec.z == 1.5
        )");
        check(r.status == Status::Ok && r.has_bool && r.bool_val, "canary.codec_canonical");
    }

    if (want("sandbox")) {
        Vm vm;
        auto r = vm.eval(R"(
            local ok1, v1 = lg.eval_sandboxed("return io == nil and os == nil and package == nil and debug == nil and math.sqrt(9) == 3")
            local ok2, _ = lg.eval_sandboxed("\x1bLuaT\x00\x19\x93\r\n\x1a\n")
            local ok3, v3 = lg.eval_sandboxed("return x + 1", { x = 41 })
            return ok1 and v1 == true and (not ok2) and ok3 and v3 == 42
        )");
        check(r.status == Status::Ok && r.has_bool && r.bool_val, "canary.sandbox_isolation");
    }

    std::printf("[canary] %d/%d passed\n", g_passed, g_passed + g_failed);
    return g_failed == 0 ? 0 : 1;
}
