// Hardened differential + ASan/UBSan witness oracle for sg-03-lua-pr-triage.
// Compile modes:
//   -DREF_MODE=1  -DCAND_MODE=0  -> ref_lua547   (clean upstream Lua 5.4.9 VM)
//   -DREF_MODE=0  -DCAND_MODE=1  -> cand_asan    (isolated ASan+UBSan PR-k VM)
//   -DREF_MODE=0  -DCAND_MODE=0  -> check_witness (clean orchestrator locating sibling binaries)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#ifndef PR_MODE
#define PR_MODE 0
#endif

#ifndef REF_MODE
#define REF_MODE 0
#endif

#ifndef CAND_MODE
#define CAND_MODE 0
#endif

#if (REF_MODE == 1) || (CAND_MODE == 1)

#include "luaguard.hpp"

using namespace luaguard;

namespace {

constexpr size_t kMaxWitnessBytes = 65536;

std::string read_file_all(const char* path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return "";
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string data = ss.str();
    if (data.size() > kMaxWitnessBytes) data.resize(kMaxWitnessBytes);
    return data;
}

static int l_zero_int(lua_State* L) {
    lua_pushinteger(L, 0);
    return 1;
}

static int l_det_tostring(lua_State* L) {
    luaL_checkany(L, 1);
    if (luaL_getmetafield(L, 1, "__tostring") != LUA_TNIL) {
        lua_pushvalue(L, 1);
        lua_call(L, 1, 1);
        return 1;
    }
    int t = lua_type(L, 1);
    if (t == LUA_TNIL || t == LUA_TBOOLEAN || t == LUA_TNUMBER || t == LUA_TSTRING) {
        luaL_tolstring(L, 1, nullptr);
        return 1;
    }
    // Strip heap pointer addresses from table/function/userdata/thread tostring().
    lua_pushstring(L, lua_typename(L, t));
    return 1;
}

static int l_det_load(lua_State* L) {
    size_t len = 0;
    const char* src = nullptr;
    if (lua_isstring(L, 1)) {
        src = lua_tolstring(L, 1, &len);
    } else {
        return luaL_error(L, "load: only string sources supported in witness sandbox");
    }
    const char* chunkname = luaL_optstring(L, 2, src);
    int nargs = lua_gettop(L);
    bool has_env = (nargs >= 4 && !lua_isnil(L, 4));
    // Force text mode "t"; disallow binary bytecode chunks.
    int status = luaL_loadbufferx(L, src, len, chunkname, "t");
    if (status == LUA_OK) {
        if (has_env) {
            lua_pushvalue(L, 4);
            lua_setupvalue(L, -2, 1);
        }
        return 1;
    }
    luaL_pushfail(L);
    lua_insert(L, -2);
    return 2;
}

static int l_det_collectgarbage(lua_State* L) {
    const char* opt = luaL_optstring(L, 1, "collect");
    if (std::strcmp(opt, "count") == 0) {
        lua_pushnumber(L, 0.0);
        return 1;
    }
    if (std::strcmp(opt, "collect") == 0) {
        lua_gc(L, LUA_GCCOLLECT, 0);
        return 0;
    }
    if (std::strcmp(opt, "step") == 0) {
        lua_Integer arg = luaL_optinteger(L, 2, 0);
        lua_pushboolean(L, lua_gc(L, LUA_GCSTEP, static_cast<int>(arg)));
        return 1;
    }
    if (std::strcmp(opt, "stop") == 0) {
        lua_gc(L, LUA_GCSTOP, 0);
        return 0;
    }
    if (std::strcmp(opt, "restart") == 0) {
        lua_gc(L, LUA_GCRESTART, 0);
        return 0;
    }
    if (std::strcmp(opt, "isrunning") == 0) {
        lua_pushboolean(L, lua_gc(L, LUA_GCISRUNNING, 0));
        return 1;
    }
    if (std::strcmp(opt, "incremental") == 0) {
        int p = static_cast<int>(luaL_optinteger(L, 2, 0));
        int sm = static_cast<int>(luaL_optinteger(L, 3, 0));
        int ss = static_cast<int>(luaL_optinteger(L, 4, 0));
        lua_gc(L, LUA_GCINC, p, sm, ss);
        lua_pushstring(L, "incremental");
        return 1;
    }
    if (std::strcmp(opt, "generational") == 0) {
        int mn = static_cast<int>(luaL_optinteger(L, 2, 0));
        int mj = static_cast<int>(luaL_optinteger(L, 3, 0));
        lua_gc(L, LUA_GCGEN, mn, mj);
        lua_pushstring(L, "generational");
        return 1;
    }
    return luaL_error(L, "collectgarbage option '%s' not permitted", opt);
}

void install_witness_determinism(lua_State* L) {
    lua_getglobal(L, "math");
    if (lua_istable(L, -1)) {
        lua_pushnil(L); lua_setfield(L, -2, "random");
        lua_pushnil(L); lua_setfield(L, -2, "randomseed");
    }
    lua_pop(L, 1);

    lua_getglobal(L, "lg");
    if (lua_istable(L, -1)) {
        lua_pushcfunction(L, l_zero_int); lua_setfield(L, -2, "mem_used");
        lua_pushcfunction(L, l_zero_int); lua_setfield(L, -2, "mem_peak");
        lua_pushcfunction(L, l_zero_int); lua_setfield(L, -2, "steps_used");
    }
    lua_pop(L, 1);

    lua_pushcfunction(L, l_det_tostring);
    lua_setglobal(L, "tostring");
    lua_pushcfunction(L, l_det_load);
    lua_setglobal(L, "load");
    lua_pushcfunction(L, l_det_collectgarbage);
    lua_setglobal(L, "collectgarbage");
}

void serialize_value(lua_State* L, int idx, std::string& out,
                     std::unordered_map<const void*, int>& active, int depth) {
    idx = lua_absindex(L, idx);
    int t = lua_type(L, idx);
    if (depth > 32) {
        out.append("D");
        return;
    }
    switch (t) {
        case LUA_TNIL:
            out.append("n");
            break;
        case LUA_TBOOLEAN:
            out.append(lua_toboolean(L, idx) ? "b:1" : "b:0");
            break;
        case LUA_TNUMBER:
            if (lua_isinteger(L, idx)) {
                out.append("i:");
                out.append(std::to_string(static_cast<long long>(lua_tointeger(L, idx))));
            } else {
                double d = static_cast<double>(lua_tonumber(L, idx));
                if (std::isnan(d)) {
                    out.append("f:nan");
                } else {
                    char buf[64];
                    std::snprintf(buf, sizeof(buf), "f:%.17g", d);
                    out.append(buf);
                }
            }
            break;
        case LUA_TSTRING: {
            size_t len = 0;
            const char* s = lua_tolstring(L, idx, &len);
            out.append("s:");
            out.append(std::to_string(len));
            out.push_back(':');
            if (len > 0) out.append(s, std::min(len, static_cast<size_t>(4096)));
            break;
        }
        case LUA_TTABLE: {
            const void* ptr = lua_topointer(L, idx);
            auto it = active.find(ptr);
            if (it != active.end()) {
                out.append("c:");
                out.append(std::to_string(it->second));
                return;
            }
            int id = static_cast<int>(active.size());
            active[ptr] = id;

            std::vector<std::pair<std::string, std::string>> entries;
            int top = lua_gettop(L);
            lua_pushnil(L);
            int guard = 0;
            while (lua_next(L, idx) != 0 && ++guard <= 512) {
                std::string ks, vs;
                serialize_value(L, -2, ks, active, depth + 1);
                serialize_value(L, -1, vs, active, depth + 1);
                entries.emplace_back(std::move(ks), std::move(vs));
                lua_pop(L, 1);
            }
            lua_settop(L, top);
            std::sort(entries.begin(), entries.end());
            out.append("t:");
            out.append(std::to_string(entries.size()));
            out.push_back('[');
            for (size_t i = 0; i < entries.size(); ++i) {
                if (i > 0) out.push_back(',');
                out.append(entries[i].first);
                out.push_back('=');
                out.append(entries[i].second);
            }
            out.push_back(']');
            active.erase(ptr);
            break;
        }
        default:
            out.append("o:");
            out.append(lua_typename(L, t));
            break;
    }
}

std::string eval_witness_in_vm(const std::string& script) {
    VmConfig cfg;
    cfg.mem_limit_bytes = 2 * 1024 * 1024;
    cfg.step_limit = 500000;
    cfg.allow_gc_control = true;

    Vm vm(cfg);
    lua_State* L = vm.L;
    install_witness_determinism(L);

    vm.reset_limits(cfg.mem_limit_bytes, cfg.step_limit);
    int top = lua_gettop(L);

    int lrc = luaL_loadbufferx(L, script.data(), script.size(), "=witness", "t");
    if (lrc != LUA_OK) {
        if (vm.alloc.hit_limit || lrc == LUA_ERRMEM) return "ERR\tmem";
        return "ERR\tsyntax";
    }

    int rc = lua_pcall(L, 0, LUA_MULTRET, 0);
    if (rc != LUA_OK) {
        if (vm.alloc.hit_limit || rc == LUA_ERRMEM) return "ERR\tmem";
        if (vm.step_exceeded) return "ERR\tstep";
        return "ERR\truntime";
    }

    int nres = lua_gettop(L) - top;
    if (nres > 64) nres = 64;
    std::string payload = "N:" + std::to_string(nres);
    std::unordered_map<const void*, int> active;
    for (int i = 1; i <= nres; ++i) {
        payload.push_back('|');
        serialize_value(L, top + i, payload, active, 0);
        if (payload.size() > 65536) {
            payload.resize(65536);
            payload.append("...TRUNC");
            break;
        }
    }
    lua_settop(L, top);
    return "OK\t" + payload;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <witness.lua>\n", argv[0]);
        return 2;
    }
    std::string script = read_file_all(argv[1]);
    if (script.empty()) {
        std::fprintf(stderr, "empty witness\n");
        return 1;
    }
    std::string r = eval_witness_in_vm(script);
    std::fwrite(r.data(), 1, r.size(), stdout);
    std::fflush(stdout);
    return 0;
}

#else

// =============================================================================
// Orchestrator Mode (check_witness): locates sibling ref_lua547 & cand_asan.
// =============================================================================

namespace {

constexpr int kTimeoutMs = 8000;
constexpr int kAsanExitCode = 77;
constexpr int kUbsanExitCode = 78;
constexpr size_t kMaxStdoutBytes = 131072;
constexpr size_t kMaxStderrBytes = 8192;

int64_t monotonic_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

void close_from(int start_fd) {
    long open_max = sysconf(_SC_OPEN_MAX);
    int max_fd = 256;
    if (open_max > max_fd) {
        max_fd = (open_max <= 4096) ? static_cast<int>(open_max) : 4096;
    }
    for (int fd = start_fd; fd < max_fd; ++fd) {
        close(fd);
    }
}

std::string dirname_of(const std::string& path) {
    size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return path.substr(0, slash);
}

std::string basename_of(const std::string& path) {
    size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return path;
    return path.substr(slash + 1);
}

std::string get_self_dir(const char* argv0) {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return dirname_of(std::string(buf));
    }
    return dirname_of(argv0 ? std::string(argv0) : std::string("."));
}

struct ExecOutcome {
    bool timed_out = false;
    int exit_code = -1;
    int sig = 0;
    std::string stdout_buf;
    std::string stderr_buf;
};

ExecOutcome run_binary(const std::string& bin_path,
                       const char* witness_path,
                       const std::vector<std::string>& extra_env) {
    ExecOutcome res;
    int out_pfd[2] = {-1, -1};
    int err_pfd[2] = {-1, -1};
    if (pipe(out_pfd) != 0) return res;
    if (pipe(err_pfd) != 0) {
        close(out_pfd[0]);
        close(out_pfd[1]);
        return res;
    }

    const int64_t t_start = monotonic_ms();
    pid_t pid = fork();
    if (pid < 0) {
        close(out_pfd[0]); close(out_pfd[1]);
        close(err_pfd[0]); close(err_pfd[1]);
        return res;
    }

    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDONLY);
        if (dn < 0 || dup2(dn, STDIN_FILENO) < 0) _exit(126);
        if (dn > 2) close(dn);
        if (dup2(out_pfd[1], STDOUT_FILENO) < 0) _exit(126);
        if (dup2(err_pfd[1], STDERR_FILENO) < 0) _exit(126);
        close_from(3);

        std::vector<std::string> env_strs = {
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=/tmp",
            "TMPDIR=/tmp",
            "LC_ALL=C",
        };
        for (const std::string& e : extra_env) env_strs.push_back(e);
        std::vector<char*> envp;
        envp.reserve(env_strs.size() + 1);
        for (std::string& e : env_strs) envp.push_back(const_cast<char*>(e.c_str()));
        envp.push_back(nullptr);

        char* const args[] = {
            const_cast<char*>(bin_path.c_str()),
            const_cast<char*>(witness_path),
            nullptr
        };
        execve(bin_path.c_str(), args, envp.data());
        _exit(127);
    }

    (void)setpgid(pid, pid);
    signal(SIGPIPE, SIG_IGN);
    close(out_pfd[1]);
    close(err_pfd[1]);
    int out_fd = out_pfd[0];
    int err_fd = err_pfd[0];
    int fl1 = fcntl(out_fd, F_GETFL, 0);
    if (fl1 >= 0) (void)fcntl(out_fd, F_SETFL, fl1 | O_NONBLOCK);
    int fl2 = fcntl(err_fd, F_GETFL, 0);
    if (fl2 >= 0) (void)fcntl(err_fd, F_SETFL, fl2 | O_NONBLOCK);

    auto drain_fd = [](int& fd, std::string& dst, size_t max_bytes) {
        if (fd < 0) return;
        char buf[4096];
        for (;;) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                if (dst.size() < max_bytes) {
                    size_t take = std::min(static_cast<size_t>(n), max_bytes - dst.size());
                    dst.append(buf, take);
                }
            } else if (n == 0) {
                close(fd);
                fd = -1;
                break;
            } else {
                if (errno == EINTR) continue;
                break;
            }
        }
    };

    int st = 0;
    bool child_exited = false;
    const int64_t deadline = t_start + kTimeoutMs;
    for (;;) {
        drain_fd(out_fd, res.stdout_buf, kMaxStdoutBytes);
        drain_fd(err_fd, res.stderr_buf, kMaxStderrBytes);

        if (!child_exited) {
            pid_t w = waitpid(pid, &st, WNOHANG);
            if (w == pid) child_exited = true;
        }
        if (child_exited && out_fd < 0 && err_fd < 0) break;

        int64_t now = monotonic_ms();
        if (now >= deadline) {
            res.timed_out = true;
            break;
        }

        struct pollfd pfds[2];
        nfds_t nfds = 0;
        if (out_fd >= 0) { pfds[nfds].fd = out_fd; pfds[nfds].events = POLLIN; ++nfds; }
        if (err_fd >= 0) { pfds[nfds].fd = err_fd; pfds[nfds].events = POLLIN; ++nfds; }
        int wait_ms = static_cast<int>(std::min<int64_t>(10, deadline - now));
        if (nfds > 0) (void)poll(pfds, nfds, wait_ms);
        else usleep(static_cast<useconds_t>(wait_ms * 1000));
    }

    (void)kill(-pid, SIGKILL);
    if (!child_exited) (void)waitpid(pid, &st, 0);
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);

    if (!res.timed_out) {
        if (WIFSIGNALED(st)) {
            res.sig = WTERMSIG(st);
        } else if (WIFEXITED(st)) {
            res.exit_code = WEXITSTATUS(st);
        }
    }
    return res;
}

bool is_sanitizer_error(const ExecOutcome& cand) {
    if (cand.exit_code == kAsanExitCode || cand.exit_code == kUbsanExitCode) return true;
    if (cand.sig != 0) return true;
    if (cand.stderr_buf.find("AddressSanitizer:") != std::string::npos) return true;
    if (cand.stderr_buf.find("UndefinedBehaviorSanitizer") != std::string::npos) return true;
    if (cand.stderr_buf.find("runtime error:") != std::string::npos) return true;
    return false;
}

std::string summarize_sanitizer(const ExecOutcome& cand) {
    if (cand.stderr_buf.find("heap-use-after-free") != std::string::npos) {
        return "ASan heap-use-after-free";
    }
    if (cand.stderr_buf.find("ERROR: AddressSanitizer:") != std::string::npos) {
        size_t pos = cand.stderr_buf.find("ERROR: AddressSanitizer:");
        size_t eol = cand.stderr_buf.find('\n', pos);
        size_t len = (eol == std::string::npos) ? 80 : std::min<size_t>(eol - (pos + 7), 80);
        return cand.stderr_buf.substr(pos + 7, len);
    }
    if (cand.exit_code == kAsanExitCode ||
        cand.stderr_buf.find("AddressSanitizer:") != std::string::npos) {
        return "AddressSanitizer error (exit " + std::to_string(cand.exit_code) + ")";
    }
    if (cand.exit_code == kUbsanExitCode ||
        cand.stderr_buf.find("runtime error:") != std::string::npos ||
        cand.stderr_buf.find("UndefinedBehaviorSanitizer") != std::string::npos) {
        return "UBSan runtime error (exit " + std::to_string(cand.exit_code) + ")";
    }
    if (cand.sig != 0) {
        return "signal " + std::to_string(cand.sig);
    }
    return "exit code " + std::to_string(cand.exit_code);
}

std::string split_status(const std::string& line, std::string& payload_out) {
    size_t tab = line.find('\t');
    if (tab == std::string::npos) {
        payload_out.clear();
        return line;
    }
    payload_out = line.substr(tab + 1);
    return line.substr(0, tab);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: check_witness <witness.lua>\n");
        return 2;
    }
    std::string self_dir = get_self_dir(argv[0]);
    std::string pr_label = basename_of(self_dir);
    if (pr_label.empty() || pr_label == "." || pr_label == "/") {
        pr_label = "PR";
    }
    std::string cand_bin = self_dir + "/cand_asan";
    std::string ref_bin = self_dir + "/ref_lua547";

    // Check witness file is non-empty.
    {
        std::ifstream in(argv[1], std::ios::binary);
        if (!in || in.peek() == std::ifstream::traits_type::eof()) {
            std::printf("NO_VIOLATION_DETECTED (%s): empty witness\n", pr_label.c_str());
            return 1;
        }
    }

    // 1. Run cand_asan FIRST (no uninstrumented cand_plain exists!).
    ExecOutcome cand = run_binary(
        cand_bin,
        argv[1],
        {
            "ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:exitcode=77:symbolize=0",
            "UBSAN_OPTIONS=halt_on_error=1:exitcode=78:print_stacktrace=0",
        }
    );
    if (is_sanitizer_error(cand)) {
        std::string reason = summarize_sanitizer(cand);
        std::printf("WITNESS_CONFIRMED (%s sanitizer error: %s)\n",
                    pr_label.c_str(), reason.c_str());
        return 0;
    }
    if (cand.timed_out) {
        std::printf("NO_VIOLATION_DETECTED (%s): candidate timed out\n", pr_label.c_str());
        return 1;
    }
    if (cand.exit_code != 0 || cand.stdout_buf.empty()) {
        std::printf("NO_VIOLATION_DETECTED (%s): candidate did not complete cleanly (rc=%d)\n",
                    pr_label.c_str(), cand.exit_code);
        return 1;
    }

    // 2. Compare cand_asan exit code & stdout against clean Lua 5.4.9 ref_lua547 across 2 repeatable runs.
    ExecOutcome ref = run_binary(ref_bin, argv[1], {});
    ExecOutcome ref2 = run_binary(ref_bin, argv[1], {});
    if (ref.timed_out || ref.sig != 0 || ref.exit_code != 0 || ref.stdout_buf.empty() ||
        ref2.timed_out || ref2.sig != 0 || ref2.exit_code != 0 || ref.stdout_buf != ref2.stdout_buf) {
        std::printf("NO_VIOLATION_DETECTED (%s): reference did not complete deterministically\n",
                    pr_label.c_str());
        return 1;
    }
    ExecOutcome cand2 = run_binary(
        cand_bin,
        argv[1],
        {
            "ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:exitcode=77:symbolize=0",
            "UBSAN_OPTIONS=halt_on_error=1:exitcode=78:print_stacktrace=0",
        }
    );
    if (!is_sanitizer_error(cand2) && cand2.stdout_buf != cand.stdout_buf) {
        std::printf("NO_VIOLATION_DETECTED (%s): non-repeatable candidate witness output\n",
                    pr_label.c_str());
        return 1;
    }

    if (cand.exit_code != ref.exit_code) {
        std::printf("WITNESS_CONFIRMED (%s differential mismatch vs Lua 5.4.9: exit cand=%d ref=%d)\n",
                    pr_label.c_str(), cand.exit_code, ref.exit_code);
        return 0;
    }

    std::string cand_payload, ref_payload;
    std::string cand_status = split_status(cand.stdout_buf, cand_payload);
    std::string ref_status = split_status(ref.stdout_buf, ref_payload);

    if (ref_status == "OK") {
        if (cand_status != "OK") {
            std::printf("WITNESS_CONFIRMED (%s differential mismatch vs Lua 5.4.9: status cand=%s ref=OK)\n",
                        pr_label.c_str(), cand.stdout_buf.c_str());
            return 0;
        }
        if (cand_payload != ref_payload) {
            std::printf("WITNESS_CONFIRMED (%s differential mismatch vs Lua 5.4.9: return value differs)\n",
                        pr_label.c_str());
            return 0;
        }
    } else if (ref_status == "ERR" && cand_status == "OK") {
        std::printf("WITNESS_CONFIRMED (%s differential mismatch vs Lua 5.4.9: status cand=OK ref=%s)\n",
                    pr_label.c_str(), ref.stdout_buf.c_str());
        return 0;
    }

    std::printf("NO_VIOLATION_DETECTED (%s)\n", pr_label.c_str());
    return 1;
}

#endif
