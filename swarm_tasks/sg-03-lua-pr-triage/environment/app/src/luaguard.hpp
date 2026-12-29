#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" {
#include "lauxlib.h"
#include "lua.h"
#include "lualib.h"
}

namespace luaguard {

enum class Status {
    Ok = 0,
    MemLimitExceeded = 1,
    StepLimitExceeded = 2,
    RuntimeError = 3,
    InvalidInput = 4,
    SyntaxError = 5,
    SecurityError = 6,
};

const char* status_name(Status s);

struct AllocTracker {
    int64_t used_bytes = 0;
    size_t peak_bytes = 0;
    size_t limit_bytes = 0;   // 0 = unlimited
    size_t alloc_calls = 0;
    size_t free_calls = 0;
    bool hit_limit = false;
};

struct VmConfig {
    size_t mem_limit_bytes = 4 * 1024 * 1024;
    int64_t step_limit = 500000;
    bool allow_gc_control = true;
};

struct RunResult {
    Status status = Status::Ok;
    std::string message;
    std::string value_str;
    bool has_bool = false;
    bool bool_val = false;
    bool has_int = false;
    int64_t int_val = 0;
    size_t peak_bytes = 0;
    int64_t steps_used = 0;
};

struct Vm {
    lua_State* L = nullptr;
    AllocTracker alloc;
    VmConfig cfg;
    int64_t steps_used = 0;
    bool step_exceeded = false;
    bool in_hook = false;

    explicit Vm(const VmConfig& c = VmConfig{});
    ~Vm();

    Vm(const Vm&) = delete;
    Vm& operator=(const Vm&) = delete;

    void reset_limits(size_t mem_limit, int64_t step_limit);
    RunResult eval(const std::string& code, const std::string& chunk_name = "=user");
};

// Retrieve Vm* attached to the main lua_State (or coroutine derived from it).
Vm* get_vm(lua_State* L);

// Module 1: src/mod_budget.cpp
void* budget_alloc(void* ud, void* ptr, size_t osize, size_t nsize);
void  budget_hook(lua_State* L, lua_Debug* ar);
void  budget_install(Vm& vm);
void  budget_register(lua_State* L);

// Module 2: src/mod_table.cpp
void  table_register(lua_State* L);
bool  cpp_deep_eq(lua_State* L, int idx_a, int idx_b);

// Module 3: src/mod_utf8.cpp
void  utf8_register(lua_State* L);
bool  cpp_glob_match(const std::string& pattern, const std::string& text);
std::string cpp_utf8_clean(const std::string& input, bool& out_valid);

// Module 4: src/mod_coro.cpp
void  coro_register(lua_State* L);

// Module 5: src/mod_codec.cpp
void  codec_register(lua_State* L);

// Module 6: src/mod_sandbox.cpp
void  sandbox_register(lua_State* L);
void  sandbox_build_env(lua_State* L, int env_overrides_idx);
Status sandbox_load_text(lua_State* L, const char* data, size_t len,
                         const char* chunk_name, int env_overrides_idx,
                         std::string& err_out);

// Safe helper: open standard libraries and register `lg` namespace without exposing io/os/package/debug.
void install_lg_module(lua_State* L);

}  // namespace luaguard
