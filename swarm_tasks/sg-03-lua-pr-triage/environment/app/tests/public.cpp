#include "luaguard.hpp"

#include <cstdio>
#include <cstdlib>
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
        Vm vm;
        auto r1 = vm.eval("return 2 + 2");
        check(r1.status == Status::Ok && r1.has_int && r1.int_val == 4, "budget.basic_eval");
        auto r2 = vm.eval("return lg.mem_limit() > 0");
        check(r2.status == Status::Ok && r2.has_bool && r2.bool_val, "budget.mem_limit_exposed");
        auto r3 = vm.eval("return type(lg.mem_used()) == 'number' and type(lg.steps_used()) == 'number'");
        check(r3.status == Status::Ok && r3.has_bool && r3.bool_val, "budget.api_types");
    }

    if (want("table")) {
        Vm vm;
        auto r1 = vm.eval("return lg.deep_eq(42, 42)");
        check(r1.status == Status::Ok && r1.bool_val, "table.eq_int");
        auto r2 = vm.eval("return not lg.deep_eq(1, 1.0)");
        check(r2.status == Status::Ok && r2.bool_val, "table.int_vs_float");
        auto r3 = vm.eval("return not lg.is_frozen({})");
        check(r3.status == Status::Ok && r3.bool_val, "table.unfrozen_false");
    }

    if (want("utf8")) {
        Vm vm;
        auto r1 = vm.eval("return lg.glob_match('hello', 'hello')");
        check(r1.status == Status::Ok && r1.bool_val, "utf8.glob_exact");
        auto r2 = vm.eval("local s, ok = lg.utf8_clean('abc'); return ok and s == 'abc'");
        check(r2.status == Status::Ok && r2.bool_val, "utf8.clean_ascii");
        auto r3 = vm.eval("return not lg.glob_match('abc', 'abd')");
        check(r3.status == Status::Ok && r3.bool_val, "utf8.glob_mismatch");
    }

    if (want("coro")) {
        Vm vm;
        auto r1 = vm.eval("local s = lg.new_scheduler(); return s:pending() == 0");
        check(r1.status == Status::Ok && r1.bool_val, "coro.new_empty");
        auto r2 = vm.eval("local s = lg.new_scheduler(); return s:step() == nil");
        check(r2.status == Status::Ok && r2.bool_val, "coro.step_empty");
        auto r3 = vm.eval("local s = lg.new_scheduler(); local r = s:run_all(10); return #r == 0");
        check(r3.status == Status::Ok && r3.bool_val, "coro.run_all_empty");
    }

    if (want("codec")) {
        Vm vm;
        auto r1 = vm.eval("return lg.encode(nil) == 'null' and lg.decode('null') == nil");
        check(r1.status == Status::Ok && r1.bool_val, "codec.null");
        auto r2 = vm.eval("return lg.encode(true) == 'true' and lg.decode('false') == false");
        check(r2.status == Status::Ok && r2.bool_val, "codec.bool");
        auto r3 = vm.eval("return lg.decode(lg.encode('hi\"\\\\')) == 'hi\"\\\\'");
        check(r3.status == Status::Ok && r3.bool_val, "codec.string_basic");
    }

    if (want("sandbox")) {
        Vm vm;
        auto r1 = vm.eval("local ok, v = lg.eval_sandboxed('return 6 * 7'); return ok and v == 42");
        check(r1.status == Status::Ok && r1.bool_val, "sandbox.basic_math");
        auto r2 = vm.eval("local ok, _ = lg.eval_sandboxed('return )bad('); return not ok");
        check(r2.status == Status::Ok && r2.bool_val, "sandbox.syntax_err");
        auto r3 = vm.eval("local ok, _ = lg.eval_sandboxed('error(\"boom\")'); return not ok");
        check(r3.status == Status::Ok && r3.bool_val, "sandbox.runtime_err");
    }

    std::printf("[public] %d/%d passed\n", g_passed, g_passed + g_failed);
    return g_failed == 0 ? 0 : 1;
}
