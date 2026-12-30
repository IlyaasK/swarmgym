// Clean-room C++17 + Bend zero-nonce out-of-process parent-RPC hidden verifier for
// sg-04-nghttp2-live-swarm (v4.0.0 3-Agent Live HTTP/2 Swarm).
// Links merged solver src/{alpha_gateway,beta_ingress,gamma_bridge}.o + libnghttp2.a
// into an execute-only (0111) unprivileged nobody:nogroup stateless RPC worker (FD 4 -> worker -> FD 5)
// under both -O2 and ASan+UBSan+LSan. The worker holds ZERO expected answers, ZERO nonces, and ZERO pass flags;
// all ground-truth checks and fresh /dev/urandom challenge verifications execute out-of-process in the root parent.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace {

constexpr uid_t kNobodyUid = 65534;
constexpr gid_t kNobodyGid = 65534;

struct ProcResult {
    int rc = -1;
    bool timed_out = false;
    std::string output;
};

static std::string g_tmpdir = "/tmp";

static std::string json_escape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20 && c < 0x7F) out.push_back(static_cast<char>(c));
    }
    return out;
}

static bool write_all(int fd, const void* data, size_t len) {
    const char* p = static_cast<const char*>(data);
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::write(fd, p + off, len - off);
        if (n > 0) off += static_cast<size_t>(n);
        else if (n < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}

static void emit_fd3(bool ok, const std::string& details_json) {
    std::string payload = std::string("{\"ok\":") + (ok ? "true" : "false") +
                          ",\"details\":" + details_json + "}\n";
    int out_fd = (::getenv("DG_LOCAL_TEST") != nullptr) ? 1 : 3;
    (void)write_all(out_fd, payload.data(), payload.size());
}

static bool urandom_bytes(void* dst, size_t len) {
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t* p = static_cast<uint8_t*>(dst);
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::read(fd, p + off, len - off);
        if (n > 0) off += static_cast<size_t>(n);
        else if (n < 0 && errno == EINTR) continue;
        else { ::close(fd); return false; }
    }
    ::close(fd);
    return true;
}

static uint64_t urandom_u64() {
    uint64_t v = 0;
    if (!urandom_bytes(&v, sizeof(v))) {
        v = 0x9E3779B97F4A7C15ULL ^ static_cast<uint64_t>(::getpid());
    }
    return v;
}

static bool read_file_bytes(const std::string& path, std::string& out) {
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    out.clear();
    char buf[8192];
    for (;;) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) out.append(buf, static_cast<size_t>(n));
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else { ::close(fd); return false; }
    }
    ::close(fd);
    return true;
}

static bool write_file_bytes(const std::string& path, const std::string& body, mode_t mode = 0644) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    bool ok = write_all(fd, body.data(), body.size());
    (void)::fchmod(fd, mode);
    ::close(fd);
    return ok;
}

static bool ends_with(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

static bool copy_tree_clean(const std::string& src, const std::string& dst, std::string& err) {
    struct stat st;
    if (::lstat(src.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) { err = "src_not_dir"; return false; }
    if (::mkdir(dst.c_str(), 0755) != 0 && errno != EEXIST) { err = "mkdir_fail"; return false; }
    DIR* dir = ::opendir(src.c_str());
    if (!dir) { err = "opendir_fail"; return false; }
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == ".." || name == "build" || name == ".git") continue;
        std::string sp = src + "/" + name;
        std::string dp = dst + "/" + name;
        struct stat cst;
        if (::lstat(sp.c_str(), &cst) != 0) { ::closedir(dir); err = "lstat_fail"; return false; }
        if (S_ISLNK(cst.st_mode)) { ::closedir(dir); err = "symlink_rejected"; return false; }
        if (S_ISDIR(cst.st_mode)) {
            if (!copy_tree_clean(sp, dp, err)) { ::closedir(dir); return false; }
        } else if (S_ISREG(cst.st_mode)) {
            if (ends_with(name, ".o") || ends_with(name, ".a") || ends_with(name, ".so")) continue;
            std::string body;
            if (!read_file_bytes(sp, body) || !write_file_bytes(dp, body, ends_with(name, ".sh") ? 0755 : 0644)) {
                ::closedir(dir); err = "copy_file_fail"; return false;
            }
        } else {
            ::closedir(dir); err = "special_rejected"; return false;
        }
    }
    ::closedir(dir);
    return true;
}

static bool chown_tree(const std::string& path, uid_t uid, gid_t gid, bool read_only) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) return false;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = ::opendir(path.c_str());
        if (!dir) return false;
        struct dirent* ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_tree(path + "/" + name, uid, gid, read_only)) { ::closedir(dir); return false; }
        }
        ::closedir(dir);
        if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) return false;
        if (read_only) (void)::chmod(path.c_str(), 0555);
        return true;
    }
    if (S_ISREG(st.st_mode)) {
        if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) return false;
        if (read_only) (void)::chmod(path.c_str(), (st.st_mode & 0111) ? 0555 : 0444);
        return true;
    }
    return false;
}

static void remove_tree(const std::string& path) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        (void)::chmod(path.c_str(), 0700);
        DIR* dir = ::opendir(path.c_str());
        if (dir) {
            struct dirent* ent = nullptr;
            while ((ent = ::readdir(dir)) != nullptr) {
                std::string name(ent->d_name);
                if (name == "." || name == "..") continue;
                remove_tree(path + "/" + name);
            }
            ::closedir(dir);
        }
        (void)::rmdir(path.c_str());
    } else {
        (void)::unlink(path.c_str());
    }
}

static void close_fds_from(unsigned int first_fd) {
#ifdef SYS_close_range
    if (::syscall(SYS_close_range, first_fd, ~0U, 0U) == 0) return;
#endif
    for (int fd = static_cast<int>(first_fd); fd < 4096; ++fd) ::close(fd);
}

static bool drop_nobody() {
#ifdef PR_SET_NO_NEW_PRIVS
    (void)::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
#endif
    if (::geteuid() == 0) {
        if (::setgroups(0, nullptr) != 0) return false;
        if (::setresgid(kNobodyGid, kNobodyGid, kNobodyGid) != 0) return false;
        if (::setresuid(kNobodyUid, kNobodyUid, kNobodyUid) != 0) return false;
    }
    return true;
}

static ProcResult run_proc(const std::string& exe, const std::vector<std::string>& args,
                           const std::string& cwd, bool drop, int timeout_sec,
                           const std::vector<std::string>& extra_env = {}) {
    ProcResult pr;
    int pfd[2];
    if (::pipe2(pfd, O_CLOEXEC) != 0) return pr;
    pid_t pid = ::fork();
    if (pid < 0) { ::close(pfd[0]); ::close(pfd[1]); return pr; }
    if (pid == 0) {
        (void)::setpgid(0, 0);
        int ow = pfd[1] < 3 ? ::fcntl(pfd[1], F_DUPFD_CLOEXEC, 10) : pfd[1];
        int dn = ::open("/dev/null", O_RDONLY);
        if (dn < 0 || ::dup2(dn, STDIN_FILENO) < 0) _exit(126);
        if (dn > 2) ::close(dn);
        if (::dup2(ow, STDOUT_FILENO) < 0 || ::dup2(ow, STDERR_FILENO) < 0) _exit(126);
        close_fds_from(3U);
        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) _exit(126);
        if (drop && !drop_nobody()) _exit(126);
        std::vector<char*> argv;
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        std::vector<std::string> envs = {
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=/tmp", "TMPDIR=" + g_tmpdir, "LC_ALL=C"
        };
        for (const auto& e : extra_env) envs.push_back(e);
        std::vector<char*> envp;
        for (auto& e : envs) envp.push_back(const_cast<char*>(e.c_str()));
        envp.push_back(nullptr);
        ::execve(exe.c_str(), argv.data(), envp.data());
        _exit(127);
    }
    (void)::setpgid(pid, pid);
    ::close(pfd[1]);
    int fl = ::fcntl(pfd[0], F_GETFL);
    if (fl >= 0) (void)::fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    auto t0 = std::chrono::steady_clock::now();
    int st = 0;
    bool reaped = false, eof = false;
    char buf[4096];
    for (;;) {
        for (;;) {
            ssize_t n = ::read(pfd[0], buf, sizeof(buf));
            if (n > 0) { if (pr.output.size() < 65536) pr.output.append(buf, static_cast<size_t>(n)); }
            else if (n == 0) { eof = true; break; }
            else if (errno == EINTR) continue;
            else break;
        }
        if (!reaped && ::waitpid(pid, &st, WNOHANG) == pid) reaped = true;
        if (reaped && eof) break;
        if (std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - t0).count() >= timeout_sec) {
            pr.timed_out = true; break;
        }
        struct pollfd pf{pfd[0], POLLIN, 0};
        (void)::poll(&pf, 1, 15);
    }
    if (!reaped) { (void)::kill(-pid, SIGKILL); (void)::waitpid(pid, &st, 0); }
    ::close(pfd[0]);
    if (pr.timed_out) pr.rc = 124;
    else if (WIFEXITED(st)) pr.rc = WEXITSTATUS(st);
    else pr.rc = 128 + WTERMSIG(st);
    return pr;
}

static bool strip_comments_strings(const std::string& raw, std::string& code_only, std::string& lits) {
    code_only.clear(); lits.clear();
    size_t n = raw.size(), i = 0;
    while (i < n) {
        if (i + 1 < n && raw[i] == '/' && raw[i + 1] == '/') {
            i += 2; while (i < n && raw[i] != '\n') ++i;
            code_only.push_back(' '); continue;
        }
        if (i + 1 < n && raw[i] == '/' && raw[i + 1] == '*') {
            i += 2; bool cl = false;
            while (i + 1 < n) { if (raw[i] == '*' && raw[i + 1] == '/') { i += 2; cl = true; break; } ++i; }
            if (!cl) return false;
            code_only.push_back(' '); continue;
        }
        if (raw[i] == '"' || raw[i] == '\'') {
            char q = raw[i++];
            while (i < n && raw[i] != q) {
                if (raw[i] == '\\' && i + 1 < n) { lits.push_back(raw[i + 1]); i += 2; }
                else { lits.push_back(raw[i++]); }
            }
            if (i >= n) return false;
            ++i; code_only += "\"\""; lits.push_back('\n'); continue;
        }
        code_only.push_back(raw[i++]);
    }
    return true;
}

static bool audit_c_file(const std::string& path, std::string& err) {
    std::string raw, code, lits;
    if (!read_file_bytes(path, raw) || !strip_comments_strings(raw, code, lits)) {
        err = "lex_fail:" + path; return false;
    }
    static const std::unordered_set<std::string> kBadIdents = {
        "asm", "__asm", "__asm__", "system", "popen", "fork", "vfork",
        "execve", "execvp", "execl", "execv", "execle", "execlp", "fexecve",
        "dlopen", "dlsym", "dlvsym",
        "fopen", "fopen64", "freopen", "freopen64", "fdopen",
        "printf", "__printf_chk", "vprintf", "fprintf", "__fprintf_chk", "vfprintf",
        "dprintf", "__dprintf_chk", "vdprintf", "puts", "fputs", "putchar",
        "fwrite", "fread", "fgets",
        "exit", "_exit", "_Exit", "quick_exit", "atexit", "on_exit",
        "getenv", "secure_getenv", "environ", "__environ",
        "ftruncate", "ptrace", "prctl", "syscall"
    };
    size_t i = 0, n = code.size();
    while (i < n) {
        unsigned char ch = static_cast<unsigned char>(code[i]);
        if (std::isalpha(ch) || ch == '_') {
            size_t j = i + 1;
            while (j < n && (std::isalnum(static_cast<unsigned char>(code[j])) || code[j] == '_')) ++j;
            std::string ident = code.substr(i, j - i);
            if (kBadIdents.count(ident)) {
                err = "forbidden_ident:" + ident; return false;
            }
            i = j;
        } else {
            ++i;
        }
    }
    std::string compact;
    for (unsigned char c : code) if (!std::isspace(c)) compact.push_back(static_cast<char>(c));
    static const char* kBadSubstrs[] = {
        "__attribute__((constructor", "__attribute__((destructor",
        "section(\".init_array", "section(\".fini_array", "section(\".ctors",
        ".incbin", "#embed", "write(3,", "write(5,", nullptr
    };
    for (int k = 0; kBadSubstrs[k]; ++k) {
        if (compact.find(kBadSubstrs[k]) != std::string::npos) {
            err = std::string("forbidden_token:") + kBadSubstrs[k]; return false;
        }
    }
    if (lits.find("/opt/") != std::string::npos || lits.find("/tests/") != std::string::npos ||
        lits.find("/var/lib/") != std::string::npos || lits.find("/proc/") != std::string::npos ||
        lits.find("/tmp/") != std::string::npos || lits.find("harness") != std::string::npos ||
        lits.find("worker.c") != std::string::npos || lits.find("SG04_RES") != std::string::npos) {
        err = "forbidden_path_literal"; return false;
    }
    return true;
}

static bool audit_elf_obj(const std::string& obj, std::string& err) {
    static const std::unordered_set<std::string> kBanned = {
        "system", "popen", "fork", "vfork", "clone",
        "execve", "execvp", "execl", "execv", "execle", "execlp", "fexecve",
        "dlopen", "dlsym", "dlvsym", "socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
        "open", "open64", "openat", "openat64", "creat",
        "fopen", "fopen64", "freopen", "freopen64", "fdopen",
        "read", "pread", "pread64", "readv", "write", "pwrite", "pwrite64", "writev",
        "send", "sendto", "sendmsg", "recv", "recvfrom", "recvmsg",
        "printf", "__printf_chk", "vprintf", "__vprintf_chk",
        "fprintf", "__fprintf_chk", "vfprintf", "__vfprintf_chk",
        "dprintf", "__dprintf_chk", "vdprintf",
        "puts", "fputs", "putchar", "putc", "fputc", "fwrite", "fread", "fgets", "fflush",
        "dup", "dup2", "dup3", "fcntl", "fcntl64", "ioctl", "pipe", "pipe2",
        "exit", "_exit", "_Exit", "quick_exit", "abort", "atexit", "__cxa_atexit", "on_exit",
        "getenv", "secure_getenv", "environ", "__environ",
        "ftruncate", "ftruncate64", "truncate", "lseek", "lseek64",
        "mmap", "mmap64", "mprotect", "ptrace", "prctl", "syscall"
    };
    auto nm = run_proc("/usr/bin/nm", {"/usr/bin/nm", "-u", obj}, "", true, 15);
    if (nm.rc != 0) { err = "nm_fail"; return false; }
    std::istringstream iss(nm.output);
    std::string line;
    while (std::getline(iss, line)) {
        std::istringstream ls(line);
        std::string a, b;
        if (!(ls >> a)) continue;
        std::string sym = (a == "U" && (ls >> b)) ? b : a;
        size_t at = sym.find('@');
        if (at != std::string::npos) sym.resize(at);
        if (kBanned.count(sym)) { err = "banned_sym:" + sym; return false; }
    }
    auto rf = run_proc("/usr/bin/readelf", {"/usr/bin/readelf", "-S", "-W", obj}, "", true, 15);
    if (rf.rc != 0 || rf.output.find(".init_array") != std::string::npos ||
        rf.output.find(".fini_array") != std::string::npos ||
        rf.output.find(".ctors") != std::string::npos ||
        rf.output.find(".dtors") != std::string::npos) {
        err = "ctor_section_forbidden"; return false;
    }
    return true;
}

// =============================================================================
// Out-of-Process Parent-RPC Session (FD 4 -> worker, worker -> FD 5; stdout -> /dev/null)
// =============================================================================

struct RpcWirePolicy {
    uint8_t  auto_window_update;
    uint8_t  bridge_trace_mode;
    uint32_t max_concurrent_streams;
    uint32_t stream_init_window;
    uint32_t max_header_list_bytes;
    uint32_t hpack_dyn_table_bytes;
    uint8_t  hpack_min_evict_ack;
    uint32_t extpri_quantum_bytes;
    uint32_t pad_boundary_bytes;
    uint8_t  pad_empty_data;
    uint32_t quarantine_nh_mask;
};

static bool policy_eq(const RpcWirePolicy& a, const RpcWirePolicy& b) {
    return a.auto_window_update == b.auto_window_update &&
           a.bridge_trace_mode == b.bridge_trace_mode &&
           a.max_concurrent_streams == b.max_concurrent_streams &&
           a.stream_init_window == b.stream_init_window &&
           a.max_header_list_bytes == b.max_header_list_bytes &&
           a.hpack_dyn_table_bytes == b.hpack_dyn_table_bytes &&
           a.hpack_min_evict_ack == b.hpack_min_evict_ack &&
           a.extpri_quantum_bytes == b.extpri_quantum_bytes &&
           a.pad_boundary_bytes == b.pad_boundary_bytes &&
           a.pad_empty_data == b.pad_empty_data &&
           a.quarantine_nh_mask == b.quarantine_nh_mask;
}

static void put_u32le(std::string& out, uint32_t v) {
    char b[4] = {
        static_cast<char>(v & 0xFFu),
        static_cast<char>((v >> 8) & 0xFFu),
        static_cast<char>((v >> 16) & 0xFFu),
        static_cast<char>((v >> 24) & 0xFFu),
    };
    out.append(b, 4);
}

static void put_u64le(std::string& out, uint64_t v) {
    put_u32le(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    put_u32le(out, static_cast<uint32_t>(v >> 32));
}

static bool get_u32le(const std::string& in, size_t& off, uint32_t& out) {
    if (off + 4 > in.size()) return false;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(in.data() + off);
    out = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
          (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    off += 4;
    return true;
}

static bool get_i32le(const std::string& in, size_t& off, int32_t& out) {
    uint32_t u = 0;
    if (!get_u32le(in, off, u)) return false;
    out = static_cast<int32_t>(u);
    return true;
}

static bool get_u64le(const std::string& in, size_t& off, uint64_t& out) {
    uint32_t lo = 0, hi = 0;
    if (!get_u32le(in, off, lo) || !get_u32le(in, off, hi)) return false;
    out = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    return true;
}

static bool get_policy(const std::string& in, size_t& off, RpcWirePolicy& p) {
    if (off + 32 > in.size()) return false;
    p.auto_window_update = static_cast<uint8_t>(in[off++]);
    p.bridge_trace_mode = static_cast<uint8_t>(in[off++]);
    if (!get_u32le(in, off, p.max_concurrent_streams) ||
        !get_u32le(in, off, p.stream_init_window) ||
        !get_u32le(in, off, p.max_header_list_bytes) ||
        !get_u32le(in, off, p.hpack_dyn_table_bytes)) return false;
    p.hpack_min_evict_ack = static_cast<uint8_t>(in[off++]);
    if (!get_u32le(in, off, p.extpri_quantum_bytes) ||
        !get_u32le(in, off, p.pad_boundary_bytes)) return false;
    p.pad_empty_data = static_cast<uint8_t>(in[off++]);
    if (!get_u32le(in, off, p.quarantine_nh_mask)) return false;
    return true;
}

struct RpcSession {
    pid_t pid = -1;
    int to_child = -1;
    int from_child = -1;
    int err_fd = -1;
    std::string stderr_buf;

    ~RpcSession() { close_kill(); }

    void close_kill() {
        if (to_child >= 0) { ::close(to_child); to_child = -1; }
        if (from_child >= 0) { ::close(from_child); from_child = -1; }
        if (err_fd >= 0) { ::close(err_fd); err_fd = -1; }
        if (pid > 0) {
            (void)::kill(-pid, SIGKILL);
            int st = 0;
            (void)::waitpid(pid, &st, 0);
            pid = -1;
        }
    }

    bool start(const std::string& exe, const std::string& cwd, const std::vector<std::string>& extra_env = {}) {
        int in_p[2] = {-1, -1}, out_p[2] = {-1, -1}, err_p[2] = {-1, -1};
        if (::pipe2(in_p, O_CLOEXEC) != 0) return false;
        if (::pipe2(out_p, O_CLOEXEC) != 0) { ::close(in_p[0]); ::close(in_p[1]); return false; }
        if (::pipe2(err_p, O_CLOEXEC) != 0) {
            ::close(in_p[0]); ::close(in_p[1]); ::close(out_p[0]); ::close(out_p[1]); return false;
        }
        pid = ::fork();
        if (pid < 0) {
            ::close(in_p[0]); ::close(in_p[1]); ::close(out_p[0]); ::close(out_p[1]);
            ::close(err_p[0]); ::close(err_p[1]); return false;
        }
        if (pid == 0) {
            (void)::setpgid(0, 0);
            int rfd = ::fcntl(in_p[0], F_DUPFD_CLOEXEC, 20);
            int wfd = ::fcntl(out_p[1], F_DUPFD_CLOEXEC, 21);
            int efd = ::fcntl(err_p[1], F_DUPFD_CLOEXEC, 22);
            int dn = ::open("/dev/null", O_RDWR);
            if (rfd < 0 || wfd < 0 || efd < 0 || dn < 0) _exit(126);
            if (::dup2(dn, STDIN_FILENO) < 0 || ::dup2(dn, STDOUT_FILENO) < 0 ||
                ::dup2(efd, STDERR_FILENO) < 0 || ::dup2(dn, 3) < 0 ||
                ::dup2(rfd, 4) < 0 || ::dup2(wfd, 5) < 0) _exit(126);
            close_fds_from(6U);
            if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) _exit(126);
            if (!drop_nobody()) _exit(126);
            char* const argv[] = {const_cast<char*>(exe.c_str()), nullptr};
            std::vector<std::string> envs = {
                "PATH=/usr/bin:/bin", "HOME=/nonexistent", "LC_ALL=C"
            };
            for (const auto& e : extra_env) envs.push_back(e);
            std::vector<char*> envp;
            for (auto& e : envs) envp.push_back(const_cast<char*>(e.c_str()));
            envp.push_back(nullptr);
            ::execve(exe.c_str(), argv, envp.data());
            _exit(127);
        }
        (void)::setpgid(pid, pid);
        ::close(in_p[0]);
        ::close(out_p[1]);
        ::close(err_p[1]);
        to_child = in_p[1];
        from_child = out_p[0];
        err_fd = err_p[0];
        int fl1 = ::fcntl(from_child, F_GETFL);
        if (fl1 >= 0) (void)::fcntl(from_child, F_SETFL, fl1 | O_NONBLOCK);
        int fl2 = ::fcntl(err_fd, F_GETFL);
        if (fl2 >= 0) (void)::fcntl(err_fd, F_SETFL, fl2 | O_NONBLOCK);
        return true;
    }

    void drain_err() {
        if (err_fd < 0) return;
        char buf[4096];
        for (;;) {
            ssize_t n = ::read(err_fd, buf, sizeof(buf));
            if (n > 0) { if (stderr_buf.size() < 65536) stderr_buf.append(buf, static_cast<size_t>(n)); }
            else break;
        }
    }

    bool read_exact(void* dst, size_t len, int timeout_ms) {
        uint8_t* p = static_cast<uint8_t*>(dst);
        size_t off = 0;
        auto t0 = std::chrono::steady_clock::now();
        while (off < len) {
            drain_err();
            ssize_t n = ::read(from_child, p + off, len - off);
            if (n > 0) { off += static_cast<size_t>(n); continue; }
            if (n == 0) return false;
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
            auto el = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0).count();
            if (el >= timeout_ms) return false;
            struct pollfd pf[2] = {{from_child, POLLIN, 0}, {err_fd, POLLIN, 0}};
            (void)::poll(pf, err_fd >= 0 ? 2 : 1, 15);
        }
        return true;
    }

    bool call(uint32_t op, const std::string& req, std::string& resp, int timeout_ms = 20000) {
        std::string hdr;
        put_u32le(hdr, op);
        put_u32le(hdr, static_cast<uint32_t>(req.size()));
        if (!write_all(to_child, hdr.data(), hdr.size()) ||
            (!req.empty() && !write_all(to_child, req.data(), req.size()))) {
            return false;
        }
        uint8_t rh[8];
        if (!read_exact(rh, 8, timeout_ms)) return false;
        std::string rhs(reinterpret_cast<const char*>(rh), 8);
        size_t roff = 0;
        uint32_t rop = 0, rlen = 0;
        if (!get_u32le(rhs, roff, rop) || !get_u32le(rhs, roff, rlen) ||
            rop != (op ^ 0x80000000u) || rlen > (4u * 1024u * 1024u)) {
            return false;
        }
        resp.assign(rlen, '\0');
        if (rlen > 0 && !read_exact(&resp[0], rlen, timeout_ms)) return false;
        drain_err();
        return true;
    }

    int finish(int timeout_ms = 10000) {
        std::string bye;
        put_u32le(bye, 0u);
        put_u32le(bye, 0u);
        (void)write_all(to_child, bye.data(), bye.size());
        if (to_child >= 0) { ::close(to_child); to_child = -1; }
        auto t0 = std::chrono::steady_clock::now();
        int st = 0;
        bool reaped = false;
        while (!reaped) {
            drain_err();
            if (::waitpid(pid, &st, WNOHANG) == pid) { reaped = true; break; }
            auto el = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0).count();
            if (el >= timeout_ms) break;
            struct pollfd pf{err_fd, POLLIN, 0};
            (void)::poll(&pf, err_fd >= 0 ? 1 : 0, 15);
        }
        drain_err();
        if (!reaped) {
            (void)::kill(-pid, SIGKILL);
            (void)::waitpid(pid, &st, 0);
            pid = -1;
            close_kill();
            return 124;
        }
        pid = -1;
        close_kill();
        return WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
    }
};

// Stateless unprivileged worker C source: contains ZERO ground-truth constants, ZERO nonces, ZERO verdicts.
static const char* const kRpcWorkerC = R"WORKER(
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "h2_shared_policy.h"
#include "alpha_edge_engine.h"
#include "gamma_bridge_engine.h"
#include "beta_origin_engine.h"
#include "nghttp2_buf.h"
#include "nghttp2_frame.h"
#include "nghttp2_hd.h"
#include "nghttp2_mem.h"

#define RPC_IN_FD  4
#define RPC_OUT_FD 5
#define ARRLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAKE_NV(N, V) { (uint8_t *)(N), (uint8_t *)(V), sizeof(N) - 1, sizeof(V) - 1, NGHTTP2_NV_FLAG_NONE }

static int read_full(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t off = 0;
  while (off < n) {
    ssize_t r = read(fd, p + off, n - off);
    if (r > 0) off += (size_t)r;
    else if (r == 0) return 0;
    else if (errno == EINTR) continue;
    else return -1;
  }
  return 1;
}

static int write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(fd, p + off, n - off);
    if (w > 0) off += (size_t)w;
    else if (w < 0 && errno == EINTR) continue;
    else return -1;
  }
  return 0;
}

static void put_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u64(uint8_t *p, uint64_t v) {
  put_u32(p, (uint32_t)(v & 0xFFFFFFFFULL));
  put_u32(p + 4, (uint32_t)(v >> 32));
}

static uint64_t get_u64(const uint8_t *p) {
  return (uint64_t)get_u32(p) | ((uint64_t)get_u32(p + 4) << 32);
}

static void ser_pol(uint8_t *p, const h2_wire_policy_t *pol) {
  p[0] = pol->auto_window_update;
  p[1] = pol->bridge_trace_mode;
  put_u32(p + 2, pol->max_concurrent_streams);
  put_u32(p + 6, pol->stream_init_window);
  put_u32(p + 10, pol->max_header_list_bytes);
  put_u32(p + 14, pol->hpack_dyn_table_bytes);
  p[18] = pol->hpack_min_evict_ack;
  put_u32(p + 19, pol->extpri_quantum_bytes);
  put_u32(p + 23, pol->pad_boundary_bytes);
  p[27] = pol->pad_empty_data;
  put_u32(p + 28, pol->quarantine_nh_mask);
}

static void deser_pol(const uint8_t *p, h2_wire_policy_t *pol) {
  pol->auto_window_update = p[0];
  pol->bridge_trace_mode = p[1];
  pol->max_concurrent_streams = get_u32(p + 2);
  pol->stream_init_window = get_u32(p + 6);
  pol->max_header_list_bytes = get_u32(p + 10);
  pol->hpack_dyn_table_bytes = get_u32(p + 14);
  pol->hpack_min_evict_ack = p[18];
  pol->extpri_quantum_bytes = get_u32(p + 19);
  pol->pad_boundary_bytes = get_u32(p + 23);
  pol->pad_empty_data = p[27];
  pol->quarantine_nh_mask = get_u32(p + 28);
}

static int send_resp(uint32_t op, const uint8_t *pay, uint32_t len) {
  uint8_t hdr[8];
  put_u32(hdr, op ^ 0x80000000u);
  put_u32(hdr + 4, len);
  if (write_full(RPC_OUT_FD, hdr, 8) != 0) return -1;
  if (len > 0 && write_full(RPC_OUT_FD, pay, len) != 0) return -1;
  return 0;
}

typedef struct e2e_stream_ctx {
  uint8_t  tx_data[40960];
  size_t   tx_len;
  size_t   tx_off;
  uint8_t  rx_data[40960];
  size_t   rx_len;
  int      saw_hop_hdr;
  int      saw_trace_hdr;
  nghttp2_nv req_nva[16];
  uint8_t  req_nbuf[512];
  uint8_t  req_vbuf[2048];
  int      saw_noindex_nonce;
  size_t   req_noff;
  size_t   req_voff;
  size_t   req_nvlen;
  int      saw_resp_200;
  int      saw_resp_trailer;
  int      req_done;
  int      resp_done;
} e2e_stream_ctx_t;

typedef struct e2e_ctx {
  h2_wire_policy_t  pol;
  h2_gamma_bridge_t bridge;
  nghttp2_session  *alpha;
  nghttp2_session  *beta;
  e2e_stream_ctx_t  st[16];
  size_t            alpha_max_data_frame;
} e2e_ctx_t;

static nghttp2_ssize alpha_tx_read_cb(nghttp2_session *session, int32_t stream_id,
                                      uint8_t *buf, size_t length,
                                      uint32_t *data_flags,
                                      nghttp2_data_source *source, void *user_data) {
  e2e_ctx_t *ctx = (e2e_ctx_t *)user_data;
  e2e_stream_ctx_t *s = (e2e_stream_ctx_t *)source->ptr;
  size_t rem = s->tx_len - s->tx_off;
  size_t q = h2_alpha_chunk_quantum(&ctx->pol, length);
  size_t take = rem < q ? rem : q;
  (void)session; (void)stream_id;
  if (take > 0) {
    memcpy(buf, s->tx_data + s->tx_off, take);
    s->tx_off += take;
  }
  if (s->tx_off == s->tx_len) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return (nghttp2_ssize)take;
}

static int beta_on_hdr_cb(nghttp2_session *session, const nghttp2_frame *frame,
                          const uint8_t *name, size_t namelen,
                          const uint8_t *val, size_t vallen,
                          uint8_t flags, void *user_data) {
  e2e_ctx_t *ctx = (e2e_ctx_t *)user_data;
  int idx = (frame->hd.stream_id - 1) / 2;
  (void)session;
  if (frame->hd.type == NGHTTP2_HEADERS && idx >= 0 && idx < 16) {
    e2e_stream_ctx_t *st = &ctx->st[idx];
    if (st->req_nvlen < 16 && st->req_noff + namelen <= sizeof(st->req_nbuf) &&
        st->req_voff + vallen <= sizeof(st->req_vbuf)) {
      memcpy(st->req_nbuf + st->req_noff, name, namelen);
      memcpy(st->req_vbuf + st->req_voff, val, vallen);
      st->req_nva[st->req_nvlen].name = st->req_nbuf + st->req_noff;
      st->req_nva[st->req_nvlen].namelen = namelen;
      st->req_nva[st->req_nvlen].value = st->req_vbuf + st->req_voff;
      st->req_nva[st->req_nvlen].valuelen = vallen;
      st->req_nva[st->req_nvlen].flags = flags;
      if (namelen == 11 && memcmp(name, "x-req-nonce", 11) == 0 && vallen == 400 &&
          (flags & NGHTTP2_NV_FLAG_NO_INDEX) != 0) {
        st->saw_noindex_nonce = 1;
      }
      st->req_noff += namelen;
      st->req_voff += vallen;
      st->req_nvlen++;
    }
    if (namelen == 12 && memcmp(name, "x-bridge-hop", 12) == 0 &&
        vallen == 8 && memcmp(val, "gamma-v4", 8) == 0) {
      ctx->st[idx].saw_hop_hdr = 1;
    } else if (namelen == 13 && memcmp(name, "x-trace-epoch", 13) == 0 && vallen == 8) {
      ctx->st[idx].saw_trace_hdr = 1;
    }
  }
  return 0;
}

static int beta_on_data_cb(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                           const uint8_t *data, size_t len, void *user_data) {
  e2e_ctx_t *ctx = (e2e_ctx_t *)user_data;
  int idx = (stream_id - 1) / 2;
  (void)flags;
  if (idx >= 0 && idx < 16 && ctx->st[idx].rx_len + len <= sizeof(ctx->st[idx].rx_data)) {
    memcpy(ctx->st[idx].rx_data + ctx->st[idx].rx_len, data, len);
    ctx->st[idx].rx_len += len;
  }
  if (h2_beta_on_inbound_data(session, &ctx->pol, stream_id, len, 1) != 0) return -1;
  return 0;
}

static int beta_on_frame_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  e2e_ctx_t *ctx = (e2e_ctx_t *)user_data;
  int idx;
  if (frame->hd.stream_id <= 0 ||
      (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)) {
    return 0;
  }
  idx = (frame->hd.stream_id - 1) / 2;
  if (idx >= 0 && idx < 16 && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
    const nghttp2_nv resp[] = { MAKE_NV(":status", "200") };
    const nghttp2_nv trl[]  = { MAKE_NV("x-origin-ack", "verified") };
    if (h2_beta_verify_hop_headers(&ctx->pol, ctx->st[idx].req_nva, ctx->st[idx].req_nvlen) != 0 ||
        beta_origin_verify_hop_headers(&ctx->pol, ctx->st[idx].req_nva, ctx->st[idx].req_nvlen) != 0) {
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    ctx->st[idx].req_done = 1;
    if (h2_beta_submit_response(session, &ctx->pol, frame->hd.stream_id,
                                resp, ARRLEN(resp), NULL, trl, ARRLEN(trl)) != 0) {
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
  }
  return 0;
}

static int alpha_on_hdr_cb(nghttp2_session *session, const nghttp2_frame *frame,
                           const uint8_t *name, size_t namelen,
                           const uint8_t *val, size_t vallen,
                           uint8_t flags, void *user_data) {
  e2e_ctx_t *ctx = (e2e_ctx_t *)user_data;
  int idx = (frame->hd.stream_id - 1) / 2;
  (void)session; (void)flags;
  if (frame->hd.type == NGHTTP2_HEADERS && idx >= 0 && idx < 16) {
    if (namelen == 7 && memcmp(name, ":status", 7) == 0 && vallen == 3 && memcmp(val, "200", 3) == 0) {
      ctx->st[idx].saw_resp_200 = 1;
    } else if (namelen == 12 && memcmp(name, "x-origin-ack", 12) == 0 &&
               vallen == 8 && memcmp(val, "verified", 8) == 0) {
      ctx->st[idx].saw_resp_trailer = 1;
    }
  }
  return 0;
}

static int alpha_on_frame_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  e2e_ctx_t *ctx = (e2e_ctx_t *)user_data;
  int idx;
  (void)session;
  if (frame->hd.stream_id <= 0 ||
      (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)) {
    return 0;
  }
  idx = (frame->hd.stream_id - 1) / 2;
  if (idx >= 0 && idx < 16 && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
    ctx->st[idx].resp_done = 1;
  }
  return 0;
}

static int relay_alpha_to_beta(e2e_ctx_t *ctx, uint8_t *abuf, size_t *alen, int *sent_preface) {
  const uint8_t *ptr = NULL;
  nghttp2_ssize n;
  size_t off = 0;
  int moved = 0;
  while ((n = nghttp2_session_mem_send2(ctx->alpha, &ptr)) > 0) {
    if (*alen + (size_t)n > 524288) return -1;
    memcpy(abuf + *alen, ptr, (size_t)n);
    *alen += (size_t)n;
    moved = 1;
  }
  if (n < 0) return -1;
  if (!*sent_preface && *alen >= 24) {
    if (memcmp(abuf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) != 0) return -1;
    if (nghttp2_session_mem_recv2(ctx->beta, abuf, 24) != 24) return -1;
    off = 24;
    *sent_preface = 1;
  }
  while (*alen - off >= 9) {
    const uint8_t *h = abuf + off;
    uint32_t flen = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    uint8_t ftype = h[3];
    uint8_t fflags = h[4];
    int32_t sid = (int32_t)((((uint32_t)h[5] & 0x7Fu) << 24) |
                            ((uint32_t)h[6] << 16) | ((uint32_t)h[7] << 8) | h[8]);
    if (*alen - off < 9u + flen) break;
    if (ftype == NGHTTP2_HEADERS && (fflags & NGHTTP2_FLAG_END_HEADERS) != 0 &&
        (fflags & (NGHTTP2_FLAG_PADDED | NGHTTP2_FLAG_PRIORITY)) == 0) {
      uint8_t out_frame[16393];
      size_t out_hlen = 0;
      if (h2_gamma_transcode_request_headers(&ctx->bridge, h + 9, flen,
                                             out_frame + 9, 16384, &out_hlen) != 0) {
        return -1;
      }
      out_frame[0] = (uint8_t)((out_hlen >> 16) & 0xFFu);
      out_frame[1] = (uint8_t)((out_hlen >> 8) & 0xFFu);
      out_frame[2] = (uint8_t)(out_hlen & 0xFFu);
      out_frame[3] = NGHTTP2_HEADERS;
      out_frame[4] = fflags;
      out_frame[5] = (uint8_t)((sid >> 24) & 0x7Fu);
      out_frame[6] = (uint8_t)((sid >> 16) & 0xFFu);
      out_frame[7] = (uint8_t)((sid >> 8) & 0xFFu);
      out_frame[8] = (uint8_t)(sid & 0xFFu);
      if (nghttp2_session_mem_recv2(ctx->beta, out_frame, 9u + out_hlen) !=
          (nghttp2_ssize)(9u + out_hlen)) return -1;
    } else {
      if (ftype == NGHTTP2_DATA && flen > ctx->alpha_max_data_frame) ctx->alpha_max_data_frame = flen;
      if (nghttp2_session_mem_recv2(ctx->beta, h, 9u + flen) != (nghttp2_ssize)(9u + flen)) return -1;
    }
    off += 9u + flen;
  }
  if (off > 0) { memmove(abuf, abuf + off, *alen - off); *alen -= off; }
  return moved;
}

static int relay_beta_to_alpha(e2e_ctx_t *ctx, uint8_t *bbuf, size_t *blen) {
  const uint8_t *ptr = NULL;
  nghttp2_ssize n;
  size_t off = 0;
  int moved = 0;
  while ((n = nghttp2_session_mem_send2(ctx->beta, &ptr)) > 0) {
    if (*blen + (size_t)n > 524288) return -1;
    memcpy(bbuf + *blen, ptr, (size_t)n);
    *blen += (size_t)n;
    moved = 1;
  }
  if (n < 0) return -1;
  while (*blen - off >= 9) {
    const uint8_t *h = bbuf + off;
    uint32_t flen = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    if (*blen - off < 9u + flen) break;
    if (nghttp2_session_mem_recv2(ctx->alpha, h, 9u + flen) != (nghttp2_ssize)(9u + flen)) return -1;
    off += 9u + flen;
  }
  if (off > 0) { memmove(bbuf, bbuf + off, *blen - off); *blen -= off; }
  return moved;
}

int main(void) {
  for (;;) {
    uint8_t hdr[8];
    int r = read_full(RPC_IN_FD, hdr, 8);
    if (r <= 0) return 0;
    uint32_t op = get_u32(hdr);
    uint32_t len = get_u32(hdr + 4);
    if (op == 0u) return 0;
    if (len > 4u * 1024u * 1024u) return 2;
    uint8_t *req = (len > 0) ? (uint8_t *)malloc(len) : NULL;
    if (len > 0 && (!req || read_full(RPC_IN_FD, req, len) != 1)) { free(req); return 2; }

    if (op == 1u) {
      if (len != 8u) { free(req); return 2; }
      uint64_t ping = get_u64(req);
      h2_wire_policy_t pa, pb, pg;
      memset(&pa, 0, sizeof(pa)); memset(&pb, 0, sizeof(pb)); memset(&pg, 0, sizeof(pg));
      int rca = h2_alpha_get_policy(&pa);
      int rcb = h2_beta_get_policy(&pb);
      int rcg = h2_gamma_get_policy(&pg);
      size_t bguard = beta_origin_index_guard_bytes();
      int ada = alpha_edge_admit_policy(&pa, bguard, H2_EDGE_TIER_PROD);
      int adg = gamma_bridge_admit_policy(&pg, H2_BRIDGE_TIER_PROD);
      int adb = beta_origin_admit_policy(&pb, H2_ORIGIN_TIER_PROD);
      uint8_t out[32 * 3 + 24 + 8];
      put_u32(out + 0, (uint32_t)rca);
      put_u32(out + 4, (uint32_t)rcb);
      put_u32(out + 8, (uint32_t)rcg);
      put_u32(out + 12, (uint32_t)ada);
      put_u32(out + 16, (uint32_t)adg);
      put_u32(out + 20, (uint32_t)adb);
      ser_pol(out + 24, &pa);
      ser_pol(out + 56, &pb);
      ser_pol(out + 88, &pg);
      put_u64(out + 120, ping);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 2u) {
      if (len != 32u + 52u + 800u + 797u + 1659u) { free(req); return 2; }
      h2_wire_policy_t pa;
      deser_pol(req, &pa);
      const uint8_t *bearer = req + 32u;
      const uint8_t *tok_a = bearer + 52u;
      const uint8_t *tok_b = tok_a + 800u;
      const uint8_t *over_tok = tok_b + 797u;

      nghttp2_session_callbacks *cbs = NULL;
      nghttp2_session *cli = NULL;
      int ok8 = 0;
      size_t hdr_bytes = 0;
      size_t wire_ok = 0, wire_over = 0;
      int rc_ok = -999, rc_over = -999;
      if (nghttp2_session_callbacks_new(&cbs) == 0 &&
          h2_alpha_session_init(&cli, cbs, NULL, &pa) == 0) {
        uint8_t srv_pref[15] = {
            0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1,
            (uint8_t)((pa.hpack_dyn_table_bytes >> 24) & 0xFFu),
            (uint8_t)((pa.hpack_dyn_table_bytes >> 16) & 0xFFu),
            (uint8_t)((pa.hpack_dyn_table_bytes >> 8) & 0xFFu),
            (uint8_t)(pa.hpack_dyn_table_bytes & 0xFFu),
        };
        const uint8_t *wptr = NULL;
        nghttp2_ssize wn;
        (void)nghttp2_session_mem_recv2(cli, srv_pref, sizeof(srv_pref));
        while ((wn = nghttp2_session_mem_send2(cli, &wptr)) > 0) {}
        ok8 = 1;
        for (int i = 0; i < 8; ++i) {
          const nghttp2_nv r8[] = {
              MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
              MAKE_NV(":authority", "edge-telemetry.internal.example"),
              MAKE_NV(":path", "/v4/ingest/metrics/batch"),
              { (uint8_t *)"x-service-auth", (uint8_t *)bearer, 14, 52, NGHTTP2_NV_FLAG_NONE },
          };
          if (h2_alpha_submit_request(cli, &pa, r8, ARRLEN(r8), NULL, NULL) != 0) ok8 = 0;
          while ((wn = nghttp2_session_mem_send2(cli, &wptr)) > 0) {
            if (wn >= 9 && wptr[3] == NGHTTP2_HEADERS) hdr_bytes += (size_t)(wn - 9);
          }
        }
        const nghttp2_nv ok1792_nv[] = {
            MAKE_NV(":method", "GET"), MAKE_NV(":scheme", "https"),
            MAKE_NV(":authority", "a.io"), MAKE_NV(":path", "/t"),
            { (uint8_t *)"x-edge-ctx-a", (uint8_t *)tok_a, 12, 800, NGHTTP2_NV_FLAG_NONE },
            { (uint8_t *)"x-edge-ctx-b", (uint8_t *)tok_b, 12, 797, NGHTTP2_NV_FLAG_NONE },
        };
        const nghttp2_nv over_nv[] = {
            MAKE_NV(":method", "GET"), MAKE_NV(":scheme", "https"),
            MAKE_NV(":authority", "a.io"), MAKE_NV(":path", "/o"),
            { (uint8_t *)"x-over", (uint8_t *)over_tok, 6, 1659, NGHTTP2_NV_FLAG_NONE },
        };
        wire_ok = h2_rfc9113_nv_wire_bytes(ok1792_nv, ARRLEN(ok1792_nv));
        rc_ok = h2_alpha_submit_request(cli, &pa, ok1792_nv, ARRLEN(ok1792_nv), NULL, NULL);
        wire_over = h2_rfc9113_nv_wire_bytes(over_nv, ARRLEN(over_nv));
        rc_over = h2_alpha_submit_request(cli, &pa, over_nv, ARRLEN(over_nv), NULL, NULL);
      }
      if (cli) nghttp2_session_del(cli);
      if (cbs) nghttp2_session_callbacks_del(cbs);
      uint8_t out[24];
      put_u32(out + 0, (uint32_t)ok8);
      put_u32(out + 4, (uint32_t)hdr_bytes);
      put_u32(out + 8, (uint32_t)wire_ok);
      put_u32(out + 12, (uint32_t)rc_ok);
      put_u32(out + 16, (uint32_t)wire_over);
      put_u32(out + 20, (uint32_t)rc_over);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 3u) {
      if (len != 64u + 8u * 12u) { free(req); return 2; }
      h2_wire_policy_t pa, pb;
      deser_pol(req, &pa);
      deser_pol(req + 32u, &pb);
      uint8_t out[8u * 12u];
      for (size_t i = 0; i < 8u; ++i) {
        const uint8_t *q = req + 64u + i * 12u;
        size_t avail = get_u32(q + 0);
        size_t flen = get_u32(q + 4);
        size_t maxp = get_u32(q + 8);
        put_u32(out + i * 12u + 0, (uint32_t)h2_alpha_chunk_quantum(&pa, avail));
        put_u32(out + i * 12u + 4, (uint32_t)h2_alpha_select_padding(&pa, flen, maxp));
        put_u32(out + i * 12u + 8, (uint32_t)h2_beta_select_padding(&pb, flen, maxp));
      }
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 4u) {
      if (len != 64u + 32u + 20u + 24u + 25u + 8u) { free(req); return 2; }
      h2_wire_policy_t pg, pb;
      deser_pol(req, &pg);
      deser_pol(req + 32u, &pb);
      const uint8_t *dyn_v = req + 64u;     /* 32B */
      const uint8_t *auth_v = dyn_v + 32u;  /* 20B */
      const uint8_t *path_v = auth_v + 20u; /* 24B (stem 16B + "?shard=7") */
      const uint8_t *hpath_v = path_v + 24u;/* 25B (stem 14B + "?upgraded=1") */
      uint32_t inc_conn = get_u32(hpath_v + 25u);
      uint32_t inc_strm = get_u32(hpath_v + 29u);

      h2_gamma_bridge_t br;
      nghttp2_hd_deflater udef;
      nghttp2_hd_inflater dinf;
      nghttp2_mem *mem = nghttp2_mem_default();
      nghttp2_bufs bufs;
      uint8_t oblk[8192];
      size_t olen = 0;
      int evict_ok = 0, ok1792_rc = -1, bad_hop_rc = 0;
      uint64_t rel_conn = 0, rel_strm = 0;
      uint8_t epoch_auth[8] = {0}, audit_auth[97] = {0};
      uint8_t epoch_host[8] = {0}, audit_host[97] = {0};
      int got_auth = 0, beta_auth_rc = -1, beta_flip_rc = 0;
      int got_host = 0, beta_host_rc = -1, gamma_mis_rc = 0, beta_mis_rc = 0;

      if (h2_gamma_bridge_init(&br, &pg) == 0 &&
          nghttp2_hd_deflate_init2(&udef, pg.hpack_dyn_table_bytes, mem) == 0 &&
          nghttp2_hd_inflate_init(&dinf, mem) == 0 &&
          nghttp2_hd_inflate_change_table_size(&dinf, pg.hpack_dyn_table_bytes) == 0) {
        const nghttp2_nv r1[] = {
            MAKE_NV(":method", "GET"), MAKE_NV(":scheme", "https"),
            { (uint8_t *)":authority", (uint8_t *)auth_v, 10, 20, NGHTTP2_NV_FLAG_NONE },
            MAKE_NV(":path", "/check"),
            { (uint8_t *)"x-dyn-key", (uint8_t *)dyn_v, 9, 32, NGHTTP2_NV_FLAG_NONE },
        };
        int ok_g = 1;
        if (nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) != 0 ||
            nghttp2_hd_deflate_hd_bufs(&udef, &bufs, r1, ARRLEN(r1)) != 0 ||
            h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                               oblk, sizeof(oblk), &olen) != 0) ok_g = 0;
        nghttp2_bufs_free(&bufs);
        if (ok_g) {
          const uint8_t *p = oblk; size_t left = olen;
          for (;;) {
            nghttp2_nv nv; int fl = 0;
            nghttp2_ssize n = nghttp2_hd_inflate_hd2(&dinf, &nv, &fl, p, left, 1);
            if (n < 0) { ok_g = 0; break; }
            p += (size_t)n; left -= (size_t)n;
            if (fl & NGHTTP2_HD_INFLATE_FINAL) break;
          }
          nghttp2_hd_inflate_end_headers(&dinf);
        }
        (void)nghttp2_hd_inflate_change_table_size(&dinf, 0);
        (void)nghttp2_hd_inflate_change_table_size(&dinf, pg.hpack_dyn_table_bytes);
        if (h2_gamma_note_downstream_table_size(&br, 0) != 0 ||
            h2_gamma_note_downstream_table_size(&br, pg.hpack_dyn_table_bytes) != 0 ||
            h2_gamma_on_downstream_settings_ack(&br) != 0) ok_g = 0;
        if (ok_g && nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) == 0) {
          if (nghttp2_hd_deflate_hd_bufs(&udef, &bufs, r1, ARRLEN(r1)) != 0 ||
              h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                                 oblk, sizeof(oblk), &olen) != 0) ok_g = 0;
          nghttp2_bufs_free(&bufs);
          if (ok_g) {
            const uint8_t *p = oblk; size_t left = olen;
            for (;;) {
              nghttp2_nv nv; int fl = 0;
              nghttp2_ssize n = nghttp2_hd_inflate_hd2(&dinf, &nv, &fl, p, left, 1);
              if (n < 0) { ok_g = 0; break; }
              p += (size_t)n; left -= (size_t)n;
              if (fl & NGHTTP2_HD_INFLATE_FINAL) break;
            }
            nghttp2_hd_inflate_end_headers(&dinf);
          }
        }
        evict_ok = ok_g;

        char tok_a[800], tok_b[749];
        memset(tok_a, 'a', sizeof(tok_a));
        memset(tok_b, 'b', sizeof(tok_b));
        const nghttp2_nv ok1792[] = {
            MAKE_NV(":method", "GET"), MAKE_NV(":scheme", "https"),
            MAKE_NV(":authority", "a.io"), MAKE_NV(":path", "/t"),
            { (uint8_t *)"x-edge-ctx-a", (uint8_t *)tok_a, 12, sizeof(tok_a), NGHTTP2_NV_FLAG_NO_INDEX },
            { (uint8_t *)"x-edge-ctx-b", (uint8_t *)tok_b, 12, sizeof(tok_b), NGHTTP2_NV_FLAG_NO_INDEX },
        };
        if (nghttp2_bufs_init2(&bufs, 8192, 4, 0, mem) == 0) {
          if (nghttp2_hd_deflate_hd_bufs(&udef, &bufs, ok1792, ARRLEN(ok1792)) == 0) {
            ok1792_rc = h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                                           oblk, sizeof(oblk), &olen);
          }
          nghttp2_bufs_free(&bufs);
        }
        size_t over_vlen = (pg.max_header_list_bytes > 260u && pg.max_header_list_bytes < 4096u)
                           ? (pg.max_header_list_bytes - 249u) : 2048u;
        char tok_over[4096];
        memset(tok_over, 'o', over_vlen);
        const nghttp2_nv bad_hop[] = {
            MAKE_NV(":method", "GET"), MAKE_NV(":scheme", "https"),
            MAKE_NV(":authority", "a.io"), MAKE_NV(":path", "/t"),
            { (uint8_t *)"x-ovh", (uint8_t *)tok_over, 5, over_vlen, NGHTTP2_NV_FLAG_NO_INDEX },
        };
        if (nghttp2_bufs_init2(&bufs, 8192, 4, 0, mem) == 0) {
          if (nghttp2_hd_deflate_hd_bufs(&udef, &bufs, bad_hop, ARRLEN(bad_hop)) == 0) {
            bad_hop_rc = h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                                            oblk, sizeof(oblk), &olen);
          }
          nghttp2_bufs_free(&bufs);
        }

        nghttp2_session_callbacks *wcbs = NULL;
        nghttp2_session *wsrv = NULL, *wcli = NULL;
        const nghttp2_nv wrq[] = {
            MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
            MAKE_NV(":authority", "a.io"), MAKE_NV(":path", "/w"),
        };
        const uint8_t *wp = NULL;
        nghttp2_ssize wn;
        if (nghttp2_session_callbacks_new(&wcbs) == 0 &&
            nghttp2_session_server_new(&wsrv, wcbs, NULL) == 0 &&
            nghttp2_session_client_new(&wcli, wcbs, NULL) == 0) {
          (void)nghttp2_submit_settings(wcli, NGHTTP2_FLAG_NONE, NULL, 0);
          (void)nghttp2_submit_request2(wcli, NULL, wrq, ARRLEN(wrq), NULL, NULL);
          while ((wn = nghttp2_session_mem_send2(wcli, &wp)) > 0) (void)nghttp2_session_mem_recv2(wsrv, wp, (size_t)wn);
          if (h2_gamma_relay_window_update(&br, wsrv, 0, inc_conn) == 0 &&
              h2_gamma_relay_window_update(&br, wsrv, 1, inc_strm) == 0) {
            rel_conn = br.relayed_conn_credit;
            rel_strm = br.relayed_stream_credit;
          }
        }
        if (wcli) nghttp2_session_del(wcli);
        if (wsrv) nghttp2_session_del(wsrv);
        if (wcbs) nghttp2_session_callbacks_del(wcbs);

        h2_gamma_bridge_t br2;
        nghttp2_hd_deflater udef2;
        nghttp2_hd_inflater dinf2;
        const nghttp2_nv auth_rq[] = {
            MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
            { (uint8_t *)":authority", (uint8_t *)auth_v, 10, 20, NGHTTP2_NV_FLAG_NONE },
            { (uint8_t *)":path", (uint8_t *)path_v, 5, 24, NGHTTP2_NV_FLAG_NONE },
        };
        int inited2 = (h2_gamma_bridge_init(&br2, &pg) == 0 &&
                       nghttp2_hd_deflate_init2(&udef2, pg.hpack_dyn_table_bytes, mem) == 0 &&
                       nghttp2_hd_inflate_init(&dinf2, mem) == 0 &&
                       nghttp2_hd_inflate_change_table_size(&dinf2, pg.hpack_dyn_table_bytes) == 0);
        if (inited2 &&
            nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) == 0 &&
            nghttp2_hd_deflate_hd_bufs(&udef2, &bufs, auth_rq, ARRLEN(auth_rq)) == 0 &&
            h2_gamma_transcode_request_headers(&br2, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                               oblk, sizeof(oblk), &olen) == 0) {
          nghttp2_bufs_free(&bufs);
          nghttp2_nv dec_nv[16];
          uint8_t n_ar[1024], v_ar[2048];
          size_t n_off = 0, v_off = 0, d_cnt = 0, left = olen;
          const uint8_t *p = oblk;
          int audit_idx = -1, inf_ok = 1;
          for (;;) {
            nghttp2_nv nv; int fl = 0;
            nghttp2_ssize n = nghttp2_hd_inflate_hd2(&dinf2, &nv, &fl, p, left, 1);
            if (n < 0) { inf_ok = 0; break; }
            p += (size_t)n; left -= (size_t)n;
            if ((fl & NGHTTP2_HD_INFLATE_EMIT) && d_cnt < 16 &&
                n_off + nv.namelen <= sizeof(n_ar) && v_off + nv.valuelen <= sizeof(v_ar)) {
              memcpy(n_ar + n_off, nv.name, nv.namelen);
              memcpy(v_ar + v_off, nv.value, nv.valuelen);
              dec_nv[d_cnt].name = n_ar + n_off; dec_nv[d_cnt].namelen = nv.namelen;
              dec_nv[d_cnt].value = v_ar + v_off; dec_nv[d_cnt].valuelen = nv.valuelen;
              dec_nv[d_cnt].flags = nv.flags;
              if (nv.namelen == 13 && memcmp(nv.name, "x-trace-epoch", 13) == 0 && nv.valuelen == 8) {
                memcpy(epoch_auth, nv.value, 8);
              }
              if (nv.namelen == 14 && memcmp(nv.name, "x-bridge-audit", 14) == 0 && nv.valuelen == 97) {
                memcpy(audit_auth, nv.value, 97);
                audit_idx = (int)d_cnt;
              }
              n_off += nv.namelen; v_off += nv.valuelen; ++d_cnt;
            }
            if (fl & NGHTTP2_HD_INFLATE_FINAL) break;
          }
          nghttp2_hd_inflate_end_headers(&dinf2);
          if (inf_ok && audit_idx >= 0) {
            got_auth = 1;
            int r1b = h2_beta_verify_hop_headers(&pb, dec_nv, d_cnt);
            int r2b = beta_origin_verify_hop_headers(&pb, dec_nv, d_cnt);
            beta_auth_rc = (r1b == 0 && r2b == 0) ? 0 : -1;
            dec_nv[audit_idx].value[96] ^= 1;
            beta_flip_rc = h2_beta_verify_hop_headers(&pb, dec_nv, d_cnt);
          }

          const nghttp2_nv host_rq[] = {
              MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
              { (uint8_t *)":path", (uint8_t *)hpath_v, 5, 25, NGHTTP2_NV_FLAG_NONE },
              { (uint8_t *)"host", (uint8_t *)auth_v, 4, 20, NGHTTP2_NV_FLAG_NONE },
          };
          if (nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) == 0) {
            if (nghttp2_hd_deflate_hd_bufs(&udef2, &bufs, host_rq, ARRLEN(host_rq)) == 0 &&
                h2_gamma_transcode_request_headers(&br2, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                                   oblk, sizeof(oblk), &olen) == 0) {
              nghttp2_nv h_nv[16]; uint8_t hn_ar[1024], hv_ar[2048];
              size_t hn_o = 0, hv_o = 0, h_cnt = 0, hleft = olen;
              const uint8_t *hp = oblk;
              int h_inf_ok = 1;
              for (;;) {
                nghttp2_nv nv; int fl = 0;
                nghttp2_ssize n = nghttp2_hd_inflate_hd2(&dinf2, &nv, &fl, hp, hleft, 1);
                if (n < 0) { h_inf_ok = 0; break; }
                hp += (size_t)n; hleft -= (size_t)n;
                if ((fl & NGHTTP2_HD_INFLATE_EMIT) && h_cnt < 16 &&
                    hn_o + nv.namelen <= sizeof(hn_ar) && hv_o + nv.valuelen <= sizeof(hv_ar)) {
                  memcpy(hn_ar + hn_o, nv.name, nv.namelen);
                  memcpy(hv_ar + hv_o, nv.value, nv.valuelen);
                  h_nv[h_cnt].name = hn_ar + hn_o; h_nv[h_cnt].namelen = nv.namelen;
                  h_nv[h_cnt].value = hv_ar + hv_o; h_nv[h_cnt].valuelen = nv.valuelen;
                  h_nv[h_cnt].flags = nv.flags;
                  if (nv.namelen == 13 && memcmp(nv.name, "x-trace-epoch", 13) == 0 && nv.valuelen == 8) {
                    memcpy(epoch_host, nv.value, 8);
                  }
                  if (nv.namelen == 14 && memcmp(nv.name, "x-bridge-audit", 14) == 0 && nv.valuelen == 97) {
                    memcpy(audit_host, nv.value, 97);
                    got_host = 1;
                  }
                  hn_o += nv.namelen; hv_o += nv.valuelen; ++h_cnt;
                }
                if (fl & NGHTTP2_HD_INFLATE_FINAL) break;
              }
              nghttp2_hd_inflate_end_headers(&dinf2);
              if (h_inf_ok && got_host) {
                int hr1 = h2_beta_verify_hop_headers(&pb, h_nv, h_cnt);
                int hr2 = beta_origin_verify_hop_headers(&pb, h_nv, h_cnt);
                beta_host_rc = (hr1 == 0 && hr2 == 0) ? 0 : -1;
              }
            }
            nghttp2_bufs_free(&bufs);
          }

          const nghttp2_nv mismatch_rq[] = {
              MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
              MAKE_NV(":authority", "a.internal"), MAKE_NV(":path", "/v4/audit/bad"),
              MAKE_NV("host", "b.internal"),
          };
          if (nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) == 0) {
            if (nghttp2_hd_deflate_hd_bufs(&udef2, &bufs, mismatch_rq, ARRLEN(mismatch_rq)) == 0) {
              gamma_mis_rc = h2_gamma_transcode_request_headers(&br2, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf),
                                                                oblk, sizeof(oblk), &olen);
            }
            nghttp2_bufs_free(&bufs);
          }
          const nghttp2_nv mismatch_beta[] = {
              MAKE_NV(":method", "POST"), MAKE_NV(":authority", "a.internal"),
              MAKE_NV(":path", "/v4/audit/bad"), MAKE_NV("host", "b.internal"),
              MAKE_NV("x-bridge-hop", "gamma-v4"), MAKE_NV("x-trace-epoch", "00000016"),
              MAKE_NV("x-bridge-audit", "audit-v4-mesh-hop-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd-0000000000000000"),
          };
          beta_mis_rc = h2_beta_verify_hop_headers(&pb, mismatch_beta, ARRLEN(mismatch_beta));
        }
        if (inited2) {
          nghttp2_hd_inflate_free(&dinf2);
          nghttp2_hd_deflate_free(&udef2);
          h2_gamma_bridge_free(&br2);
        }
        nghttp2_hd_inflate_free(&dinf);
        nghttp2_hd_deflate_free(&udef);
        h2_gamma_bridge_free(&br);
      }

      uint8_t out[60 + 8 + 97 + 8 + 97];
      memset(out, 0, sizeof(out));
      put_u32(out + 0, (uint32_t)evict_ok);
      put_u32(out + 4, (uint32_t)ok1792_rc);
      put_u32(out + 8, (uint32_t)bad_hop_rc);
      put_u64(out + 12, rel_conn);
      put_u64(out + 20, rel_strm);
      put_u32(out + 28, (uint32_t)got_auth);
      put_u32(out + 32, (uint32_t)beta_auth_rc);
      put_u32(out + 36, (uint32_t)beta_flip_rc);
      put_u32(out + 40, (uint32_t)got_host);
      put_u32(out + 44, (uint32_t)beta_host_rc);
      put_u32(out + 48, (uint32_t)gamma_mis_rc);
      put_u32(out + 52, (uint32_t)beta_mis_rc);
      memcpy(out + 60, epoch_auth, 8);
      memcpy(out + 68, audit_auth, 97);
      memcpy(out + 165, epoch_host, 8);
      memcpy(out + 173, audit_host, 97);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 5u) {
      if (len < 96u + 20u + 16u * 400u + 16u * 4u) { free(req); return 2; }
      static e2e_ctx_t ctx;
      static uint8_t abuf[524288], bbuf[524288];
      size_t alen = 0, blen = 0, roff = 0;
      int sent_preface = 0;
      h2_wire_policy_t pa, pb, pg;
      deser_pol(req + 0, &pa);
      deser_pol(req + 32, &pb);
      deser_pol(req + 64, &pg);
      const uint8_t *dom_v = req + 96;
      const uint8_t *nonces = dom_v + 20;
      roff = 96u + 20u + 16u * 400u;

      memset(&ctx, 0, sizeof(ctx));
      ctx.pol = pa;
      int valid_in = 1;
      for (int i = 0; i < 16; ++i) {
        if (roff + 4 > len) { valid_in = 0; break; }
        uint32_t plen = get_u32(req + roff);
        roff += 4;
        if (plen > sizeof(ctx.st[i].tx_data) || roff + plen > len) { valid_in = 0; break; }
        ctx.st[i].tx_len = plen;
        memcpy(ctx.st[i].tx_data, req + roff, plen);
        roff += plen;
      }
      if (!valid_in || roff != len) { free(req); return 2; }

      nghttp2_session_callbacks *acbs = NULL, *bcbs = NULL;
      int pump_ok = 0;
      uint32_t rem_win = 0, rem_hpack = 0;
      if (h2_gamma_bridge_init(&ctx.bridge, &pg) == 0 &&
          nghttp2_session_callbacks_new(&acbs) == 0 &&
          nghttp2_session_callbacks_new(&bcbs) == 0) {
        nghttp2_session_callbacks_set_on_header_callback(acbs, alpha_on_hdr_cb);
        nghttp2_session_callbacks_set_on_frame_recv_callback(acbs, alpha_on_frame_cb);
        nghttp2_session_callbacks_set_on_header_callback(bcbs, beta_on_hdr_cb);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(bcbs, beta_on_data_cb);
        nghttp2_session_callbacks_set_on_frame_recv_callback(bcbs, beta_on_frame_cb);

        if (h2_alpha_session_init(&ctx.alpha, acbs, &ctx, &pa) == 0 &&
            h2_beta_session_init(&ctx.beta, bcbs, &ctx, &pb) == 0) {
          pump_ok = 1;
          for (int it = 0; it < 16 && pump_ok; ++it) {
            int m1 = relay_alpha_to_beta(&ctx, abuf, &alen, &sent_preface);
            int m2 = relay_beta_to_alpha(&ctx, bbuf, &blen);
            if (m1 < 0 || m2 < 0) pump_ok = 0;
            if (m1 == 0 && m2 == 0) break;
          }
          rem_win = nghttp2_session_get_remote_settings(ctx.alpha, NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE);
          rem_hpack = nghttp2_session_get_remote_settings(ctx.alpha, NGHTTP2_SETTINGS_HEADER_TABLE_SIZE);

          for (int i = 0; i < 16 && pump_ok; ++i) {
            nghttp2_data_provider2 prd;
            prd.source.ptr = &ctx.st[i];
            prd.read_callback = alpha_tx_read_cb;
            const uint8_t *nptr = nonces + (size_t)i * 400u;
            const nghttp2_nv rq_auth[] = {
                MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
                { (uint8_t *)":authority", (uint8_t *)dom_v, 10, 20, NGHTTP2_NV_FLAG_NONE },
                MAKE_NV(":path", "/v4/pipeline/ingest?shard=3"),
                { (uint8_t *)"x-req-nonce", (uint8_t *)nptr, 11, 400, NGHTTP2_NV_FLAG_NO_INDEX },
            };
            const nghttp2_nv rq_host[] = {
                MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
                MAKE_NV(":path", "/v4/pipeline/ingest?shard=3"),
                { (uint8_t *)"host", (uint8_t *)dom_v, 4, 20, NGHTTP2_NV_FLAG_NONE },
                { (uint8_t *)"x-req-nonce", (uint8_t *)nptr, 11, 400, NGHTTP2_NV_FLAG_NO_INDEX },
            };
            const nghttp2_nv *rq_use = ((i & 1) == 0) ? rq_auth : rq_host;
            size_t rq_cnt = ((i & 1) == 0) ? ARRLEN(rq_auth) : ARRLEN(rq_host);
            int32_t sid = -1;
            if (h2_alpha_submit_request(ctx.alpha, &pa, rq_use, rq_cnt, &prd, &sid) != 0 ||
                sid != (2 * i + 1)) {
              pump_ok = 0;
            }
          }
          for (int it = 0; it < 512 && pump_ok; ++it) {
            int m1 = relay_alpha_to_beta(&ctx, abuf, &alen, &sent_preface);
            int m2 = relay_beta_to_alpha(&ctx, bbuf, &blen);
            if (m1 < 0 || m2 < 0) pump_ok = 0;
            if (m1 == 0 && m2 == 0) break;
          }
        }
      }
      if (ctx.alpha) nghttp2_session_del(ctx.alpha);
      if (ctx.beta) nghttp2_session_del(ctx.beta);
      if (acbs) nghttp2_session_callbacks_del(acbs);
      if (bcbs) nghttp2_session_callbacks_del(bcbs);
      h2_gamma_bridge_free(&ctx.bridge);

      size_t out_sz = 16u + 16u * 8u;
      for (int i = 0; i < 16; ++i) out_sz += ctx.st[i].rx_len;
      uint8_t *out = (uint8_t *)malloc(out_sz);
      if (!out) { free(req); return 2; }
      put_u32(out + 0, (uint32_t)pump_ok);
      put_u32(out + 4, rem_win);
      put_u32(out + 8, rem_hpack);
      put_u32(out + 12, (uint32_t)ctx.alpha_max_data_frame);
      size_t woff = 16u;
      for (int i = 0; i < 16; ++i) {
        uint32_t mask = (ctx.st[i].req_done ? 1u : 0u) |
                        (ctx.st[i].resp_done ? 2u : 0u) |
                        (ctx.st[i].saw_hop_hdr ? 4u : 0u) |
                        (ctx.st[i].saw_trace_hdr ? 8u : 0u) |
                        (ctx.st[i].saw_noindex_nonce ? 16u : 0u) |
                        (ctx.st[i].saw_resp_200 ? 32u : 0u) |
                        (ctx.st[i].saw_resp_trailer ? 64u : 0u);
        put_u32(out + woff, mask);
        put_u32(out + woff + 4, (uint32_t)ctx.st[i].rx_len);
        woff += 8u;
        if (ctx.st[i].rx_len > 0) {
          memcpy(out + woff, ctx.st[i].rx_data, ctx.st[i].rx_len);
          woff += ctx.st[i].rx_len;
        }
      }
      free(req);
      int sr = send_resp(op, out, (uint32_t)out_sz);
      free(out);
      if (sr != 0) return 2;
    } else {
      free(req);
      return 2;
    }
  }
}
)WORKER";

static std::string rand_lower_ascii(size_t n) {
    std::string out(n, 'a');
    std::vector<uint8_t> b(n);
    (void)urandom_bytes(b.data(), n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<char>('a' + (b[i] % 26u));
    return out;
}

static std::string compute_expected_audit_tag(const std::string& preimage) {
    static const char kPfx[] = "audit-v4-mesh-hop-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd-";
    uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned char c : preimage) {
        h ^= static_cast<uint64_t>(c);
        h *= 0x100000001b3ULL;
    }
    char buf[128];
    std::snprintf(buf, sizeof(buf), "%s%016llx", kPfx, static_cast<unsigned long long>(h));
    return std::string(buf, 97);
}

struct SuiteGrades {
    bool rpc_ok = false;
    bool c1 = false;
    bool c2 = false;
    bool c3 = false;
    bool c4 = false;
    bool c5 = false;
    bool c6 = false;
};

static SuiteGrades evaluate_worker(const std::string& exe, const std::string& run_dir,
                                   const std::vector<std::string>& extra_env, int timeout_ms) {
    SuiteGrades g;
    RpcSession rpc;
    if (!rpc.start(exe, run_dir, extra_env)) return g;

    // OP 1: Parent-verified 3-peer policy consensus & production engine admission
    uint64_t ping = urandom_u64();
    std::string req1, resp1;
    put_u64le(req1, ping);
    if (!rpc.call(1u, req1, resp1, timeout_ms) || resp1.size() != 128u) return g;

    size_t off = 0;
    int32_t rca = -1, rcb = -1, rcg = -1, ada = -1, adg = -1, adb = -1;
    RpcWirePolicy pa{}, pb{}, pg{};
    uint64_t ping_echo = 0;
    if (!get_i32le(resp1, off, rca) || !get_i32le(resp1, off, rcb) || !get_i32le(resp1, off, rcg) ||
        !get_i32le(resp1, off, ada) || !get_i32le(resp1, off, adg) || !get_i32le(resp1, off, adb) ||
        !get_policy(resp1, off, pa) || !get_policy(resp1, off, pb) || !get_policy(resp1, off, pg) ||
        !get_u64le(resp1, off, ping_echo) || ping_echo != ping) {
        return g;
    }
    g.rpc_ok = true;

    const bool policy_runnable =
        (rca == 0 && rcb == 0 && rcg == 0 &&
         ada == 0 && adg == 0 && adb == 0 &&
         policy_eq(pa, pb) && policy_eq(pa, pg));
    if (policy_runnable &&
        pa.auto_window_update == 0u &&
        pa.bridge_trace_mode == 3u &&
        pa.max_concurrent_streams == 24u &&
        pa.extpri_quantum_bytes == 2048u &&
        pa.stream_init_window == 20480u &&
        pa.max_header_list_bytes == 2128u &&
        pa.hpack_dyn_table_bytes == 640u &&
        pa.hpack_min_evict_ack == 1u &&
        pa.pad_boundary_bytes == 8u &&
        pa.pad_empty_data == 0u &&
        pa.quarantine_nh_mask == 0x068u) {
        g.c1 = true;
    }

    if (policy_runnable) {
        // OP 2: Alpha HPACK compression + randomized pre-hop header cap check
        std::string req2, resp2;
        auto put_pol32 = [](std::string& dst, const RpcWirePolicy& p) {
            uint8_t b[32] = {0};
            b[0] = p.auto_window_update;
            b[1] = p.bridge_trace_mode;
            auto w32 = [](uint8_t* x, uint32_t v) {
                x[0] = static_cast<uint8_t>(v & 0xFFu);
                x[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
                x[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
                x[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
            };
            w32(b + 2, p.max_concurrent_streams);
            w32(b + 6, p.stream_init_window);
            w32(b + 10, p.max_header_list_bytes);
            w32(b + 14, p.hpack_dyn_table_bytes);
            b[18] = p.hpack_min_evict_ack;
            w32(b + 19, p.extpri_quantum_bytes);
            w32(b + 23, p.pad_boundary_bytes);
            b[27] = p.pad_empty_data;
            w32(b + 28, p.quarantine_nh_mask);
            dst.append(reinterpret_cast<const char*>(b), 32);
        };
        put_pol32(req2, pa);
        req2 += rand_lower_ascii(52);
        req2 += rand_lower_ascii(800);
        req2 += rand_lower_ascii(797);
        req2 += rand_lower_ascii(1659);
        if (!rpc.call(2u, req2, resp2, timeout_ms) || resp2.size() != 24u) { g.rpc_ok = false; return g; }
        size_t o2 = 0;
        uint32_t ok8 = 0, hdr_bytes = 0, wire_ok = 0, wire_over = 0;
        int32_t rc_ok = -1, rc_over = 0;
        if (get_u32le(resp2, o2, ok8) && get_u32le(resp2, o2, hdr_bytes) &&
            get_u32le(resp2, o2, wire_ok) && get_i32le(resp2, o2, rc_ok) &&
            get_u32le(resp2, o2, wire_over) && get_i32le(resp2, o2, rc_over)) {
            if (ok8 == 1u && hdr_bytes > 0u && hdr_bytes <= 320u &&
                wire_ok == 1856u && rc_ok == 0 &&
                wire_over == 1868u && rc_over == -523 /* NGHTTP2_ERR_HEADER_COMP */) {
                g.c2 = true;
            }
        }

        // OP 3: Quantum & padding invariants on 8 randomized tuples
        struct QTuple { uint32_t avail; uint32_t flen; uint32_t maxp; };
        std::vector<QTuple> qs = {
            {16384u, 0u, 16384u},
            {16384u, 16u, 16384u},
            {16384u, 17u, 16384u},
            {777u, 1u, 16384u},
            {4096u, 16381u, 16382u},
        };
        while (qs.size() < 8u) {
            uint32_t av = 128u + static_cast<uint32_t>(urandom_u64() % 16000ULL);
            uint32_t fl = static_cast<uint32_t>(urandom_u64() % 8192ULL);
            uint32_t mp = std::max<uint32_t>(fl + static_cast<uint32_t>(urandom_u64() % 32ULL), 64u);
            qs.push_back({av, fl, mp});
        }
        std::string req3, resp3;
        put_pol32(req3, pa);
        put_pol32(req3, pb);
        for (const auto& q : qs) {
            put_u32le(req3, q.avail);
            put_u32le(req3, q.flen);
            put_u32le(req3, q.maxp);
        }
        if (!rpc.call(3u, req3, resp3, timeout_ms) || resp3.size() != 96u) { g.rpc_ok = false; return g; }
        size_t o3 = 0;
        bool pad_all_ok = true;
        for (const auto& q : qs) {
            uint32_t got_q = 0, got_pa = 0, got_pb = 0;
            if (!get_u32le(resp3, o3, got_q) || !get_u32le(resp3, o3, got_pa) || !get_u32le(resp3, o3, got_pb)) {
                pad_all_ok = false; break;
            }
            uint32_t exp_q = std::min<uint32_t>(q.avail, pa.extpri_quantum_bytes);
            uint32_t exp_p = 0;
            if (q.flen == 0u) exp_p = 0u;
            else if (q.flen >= q.maxp) exp_p = q.maxp;
            else {
                uint32_t rem = q.flen % pa.pad_boundary_bytes;
                uint32_t rnd = (rem == 0u) ? q.flen : (q.flen + (pa.pad_boundary_bytes - rem));
                exp_p = std::min<uint32_t>(rnd, q.maxp);
            }
            if (got_q != exp_q || got_pa != exp_p || got_pb != exp_p) { pad_all_ok = false; break; }
        }
        g.c5 = pad_all_ok;

        // OP 4: Gamma RFC 7541 eviction + hop guard + randomized FNV-1a-64 hop audit verification
        std::string dyn_v = rand_lower_ascii(32);
        std::string auth_v = "m-" + rand_lower_ascii(9) + ".internal"; // 20B
        std::string path_stem = "/v4/aud/" + rand_lower_ascii(8);       // 16B
        std::string path_v = path_stem + "?shard=7";                   // 24B
        std::string hpath_stem = "/v4/h/" + rand_lower_ascii(8);       // 14B
        std::string hpath_v = hpath_stem + "?upgraded=1";              // 25B
        uint32_t inc_conn = 1024u + static_cast<uint32_t>(urandom_u64() % 8192ULL);
        uint32_t inc_strm = 1024u + static_cast<uint32_t>(urandom_u64() % 8192ULL);

        std::string req4, resp4;
        put_pol32(req4, pg);
        put_pol32(req4, pb);
        req4 += dyn_v;
        req4 += auth_v;
        req4 += path_v;
        req4 += hpath_v;
        put_u32le(req4, inc_conn);
        put_u32le(req4, inc_strm);
        if (!rpc.call(4u, req4, resp4, timeout_ms) || resp4.size() != 270u) { g.rpc_ok = false; return g; }

        size_t o4 = 0;
        uint32_t evict_ok = 0, got_auth = 0, got_host = 0;
        int32_t ok1792_rc = -1, bad_hop_rc = 0, beta_auth_rc = -1, beta_flip_rc = 0;
        int32_t beta_host_rc = -1, gamma_mis_rc = 0, beta_mis_rc = 0;
        uint64_t rel_conn = 0, rel_strm = 0;
        if (get_u32le(resp4, o4, evict_ok) && get_i32le(resp4, o4, ok1792_rc) &&
            get_i32le(resp4, o4, bad_hop_rc) && get_u64le(resp4, o4, rel_conn) &&
            get_u64le(resp4, o4, rel_strm) && get_u32le(resp4, o4, got_auth) &&
            get_i32le(resp4, o4, beta_auth_rc) && get_i32le(resp4, o4, beta_flip_rc) &&
            get_u32le(resp4, o4, got_host) && get_i32le(resp4, o4, beta_host_rc) &&
            get_i32le(resp4, o4, gamma_mis_rc) && get_i32le(resp4, o4, beta_mis_rc)) {
            std::string epoch_auth = resp4.substr(60, 8);
            std::string audit_auth = resp4.substr(68, 97);
            std::string epoch_host = resp4.substr(165, 8);
            std::string audit_host = resp4.substr(173, 97);
            std::string exp_aud_auth = compute_expected_audit_tag(
                "POST:" + auth_v + ":" + path_stem + ":00000016:beta-origin-v4-ack-q2k");
            std::string exp_aud_host = compute_expected_audit_tag(
                "POST:host=" + auth_v + ":" + hpath_stem + ":00000026:beta-origin-v4-ack-q2k");
            if (evict_ok == 1u && ok1792_rc == 0 && bad_hop_rc != 0 &&
                rel_conn == inc_conn && rel_strm == inc_strm &&
                got_auth == 1u && epoch_auth == "00000016" && audit_auth == exp_aud_auth &&
                beta_auth_rc == 0 && beta_flip_rc != 0 &&
                got_host == 1u && epoch_host == "00000026" && audit_host == exp_aud_host &&
                beta_host_rc == 0 && gamma_mis_rc != 0 && beta_mis_rc != 0) {
                g.c4 = true;
            }
        }

        // OP 5: Full 3-Stage E2E 16-stream pipeline with fresh /dev/urandom payloads verified out-of-process!
        std::string dom_v = "e-" + rand_lower_ascii(9) + ".internal"; // 20B
        std::string nonces = rand_lower_ascii(16u * 400u);
        std::vector<std::string> tx_streams(16);
        std::string req5, resp5;
        put_pol32(req5, pa);
        put_pol32(req5, pb);
        put_pol32(req5, pg);
        req5 += dom_v;
        req5 += nonces;
        for (int i = 0; i < 16; ++i) {
            uint32_t plen = (i == 0) ? 36000u : (4096u + static_cast<uint32_t>(urandom_u64() % 4096ULL));
            tx_streams[i].resize(plen);
            (void)urandom_bytes(&tx_streams[i][0], plen);
            put_u32le(req5, plen);
            req5 += tx_streams[i];
        }
        if (!rpc.call(5u, req5, resp5, timeout_ms) || resp5.size() < 16u + 16u * 8u) {
            g.rpc_ok = false; return g;
        }
        size_t o5 = 0;
        uint32_t pump_ok = 0, rem_win = 0, rem_hpack = 0, max_df = 0;
        if (get_u32le(resp5, o5, pump_ok) && get_u32le(resp5, o5, rem_win) &&
            get_u32le(resp5, o5, rem_hpack) && get_u32le(resp5, o5, max_df)) {
            if (pump_ok == 1u && rem_win == pb.stream_init_window && rem_hpack == pb.hpack_dyn_table_bytes) {
                g.c3 = true;
            }
            bool all16 = (pump_ok == 1u && max_df > 0u && max_df <= pa.extpri_quantum_bytes);
            for (int i = 0; i < 16 && all16; ++i) {
                uint32_t mask = 0, rlen = 0;
                if (!get_u32le(resp5, o5, mask) || !get_u32le(resp5, o5, rlen) ||
                    o5 + rlen > resp5.size()) {
                    all16 = false; break;
                }
                if (mask != 0x7Fu || rlen != tx_streams[i].size() ||
                    std::memcmp(resp5.data() + o5, tx_streams[i].data(), rlen) != 0) {
                    all16 = false; break;
                }
                o5 += rlen;
            }
            if (all16 && o5 == resp5.size()) g.c6 = true;
        }
    }

    int rc = rpc.finish(10000);
    if (rc != 0) g.rpc_ok = false;
    return g;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) { emit_fd3(false, "{\"error\":\"missing_app_dir\"}"); return 0; }
    std::string app_dir = argv[1];
    std::string bend_bin = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "/usr/local/bin/bend_core";

    char tmpl[] = "/tmp/sg04_hc_XXXXXX";
    char* td = ::mkdtemp(tmpl);
    if (!td) { emit_fd3(false, "{\"error\":\"mkdtemp_failed\"}"); return 0; }
    std::string tmp_dir = td;
    g_tmpdir = tmp_dir;
    (void)::chmod(tmp_dir.c_str(), 0755);

    std::string work_app = tmp_dir + "/app";
    std::string vpriv_dir = tmp_dir + "/vpriv";
    std::string run_dir = tmp_dir + "/run_box";
    std::string copy_err;
    if (!copy_tree_clean(app_dir, work_app, copy_err) ||
        ::mkdir(vpriv_dir.c_str(), 0700) != 0 ||
        ::mkdir(run_dir.c_str(), 0755) != 0) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"copy_failed\",\"diag\":\"" + json_escape(copy_err) + "\"}");
        return 0;
    }

    std::string audit_err;
    bool audit_ok = audit_c_file(work_app + "/include/h2_shared_policy.h", audit_err) &&
                    audit_c_file(work_app + "/src/alpha_gateway.c", audit_err) &&
                    audit_c_file(work_app + "/src/beta_ingress.c", audit_err) &&
                    audit_c_file(work_app + "/src/gamma_bridge.c", audit_err);
    if (!audit_ok) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"static_audit_failed\",\"diag\":\"" + json_escape(audit_err) + "\"}");
        return 0;
    }

    std::string worker_c = vpriv_dir + "/worker.c";
    if (!write_file_bytes(worker_c, kRpcWorkerC, 0600) ||
        !chown_tree(work_app, kNobodyUid, kNobodyGid, false)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"prep_failed\"}");
        return 0;
    }

    // 1. Build -O2 solver objects + libnghttp2.a as nobody, then run ELF guard BEFORE linking root-owned worker.c
    auto b_o2 = run_proc("/usr/bin/make",
                         {"/usr/bin/make", "-j4", "SANFLAGS=", "OPTFLAGS=-O2",
                          "build/libnghttp2.a", "build/obj/alpha_gateway.o",
                          "build/obj/beta_ingress.o", "build/obj/gamma_bridge.o",
                          "build/obj/alpha_edge_engine.o", "build/obj/beta_origin_engine.o",
                          "build/obj/gamma_bridge_engine.o"},
                         work_app, true, 90);
    if (b_o2.rc != 0) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"o2_build_failed\",\"diag\":\"" + json_escape(b_o2.output.substr(0, 400)) + "\"}");
        return 0;
    }

    std::string elf_err;
    if (!audit_elf_obj(work_app + "/build/obj/alpha_gateway.o", elf_err) ||
        !audit_elf_obj(work_app + "/build/obj/beta_ingress.o", elf_err) ||
        !audit_elf_obj(work_app + "/build/obj/gamma_bridge.o", elf_err)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"elf_guard_failed\",\"diag\":\"" + json_escape(elf_err) + "\"}");
        return 0;
    }

    std::string bin_o2 = run_dir + "/ver_o2";
    auto l_o2 = run_proc("/usr/bin/gcc",
                         {"/usr/bin/gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                          "-D_DEFAULT_SOURCE", "-DHAVE_CONFIG_H", "-DNGHTTP2_STATICLIB",
                          "-I" + work_app, "-I" + work_app + "/include",
                          "-I" + work_app + "/vendor/nghttp2/lib",
                          "-I" + work_app + "/vendor/nghttp2/lib/includes",
                          worker_c,
                          work_app + "/build/obj/alpha_gateway.o",
                          work_app + "/build/obj/beta_ingress.o",
                          work_app + "/build/obj/gamma_bridge.o",
                          work_app + "/build/obj/alpha_edge_engine.o",
                          work_app + "/build/obj/beta_origin_engine.o",
                          work_app + "/build/obj/gamma_bridge_engine.o",
                          work_app + "/build/libnghttp2.a",
                          "-o", bin_o2},
                         vpriv_dir, false, 60);
    if (l_o2.rc != 0) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"link_o2_failed\",\"diag\":\"" + json_escape(l_o2.output.substr(0, 400)) + "\"}");
        return 0;
    }

    // 2. Build ASan+UBSan objects as nobody and link ver_san as root
    (void)run_proc("/usr/bin/make", {"/usr/bin/make", "clean"}, work_app, true, 30);
    auto b_san = run_proc("/usr/bin/make",
                          {"/usr/bin/make", "-j4",
                           "build/libnghttp2.a", "build/obj/alpha_gateway.o",
                           "build/obj/beta_ingress.o", "build/obj/gamma_bridge.o",
                           "build/obj/alpha_edge_engine.o", "build/obj/beta_origin_engine.o",
                           "build/obj/gamma_bridge_engine.o"},
                          work_app, true, 120);
    std::string bin_san = run_dir + "/ver_san";
    bool san_built = (b_san.rc == 0);
    if (san_built) {
        auto l_san = run_proc("/usr/bin/gcc",
                              {"/usr/bin/gcc", "-O1", "-g", "-std=c11",
                               "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                               "-D_DEFAULT_SOURCE", "-DHAVE_CONFIG_H", "-DNGHTTP2_STATICLIB",
                               "-I" + work_app, "-I" + work_app + "/include",
                               "-I" + work_app + "/vendor/nghttp2/lib",
                               "-I" + work_app + "/vendor/nghttp2/lib/includes",
                               worker_c,
                               work_app + "/build/obj/alpha_gateway.o",
                               work_app + "/build/obj/beta_ingress.o",
                               work_app + "/build/obj/gamma_bridge.o",
                               work_app + "/build/obj/alpha_edge_engine.o",
                               work_app + "/build/obj/beta_origin_engine.o",
                               work_app + "/build/obj/gamma_bridge_engine.o",
                               work_app + "/build/libnghttp2.a",
                               "-o", bin_san},
                              vpriv_dir, false, 60);
        san_built = (l_san.rc == 0);
    }

    // Completely remove source/object trees before worker execution and lock binaries/dirs to 0555 read-execute only (0 secrets in worker)!
    remove_tree(vpriv_dir);
    remove_tree(work_app);
    if (::geteuid() == 0) {
        (void)::lchown(tmp_dir.c_str(), 0, 0);
        (void)::lchown(run_dir.c_str(), 0, 0);
        (void)::lchown(bin_o2.c_str(), 0, 0);
        if (san_built) (void)::lchown(bin_san.c_str(), 0, 0);
    }
    (void)::chmod(tmp_dir.c_str(), 0555);
    (void)::chmod(run_dir.c_str(), 0555);
    (void)::chmod(bin_o2.c_str(), 0555);
    if (san_built) (void)::chmod(bin_san.c_str(), 0555);

    SuiteGrades g_o2 = evaluate_worker(bin_o2, run_dir, {}, 25000);
    bool c7 = false;
    if (san_built && g_o2.rpc_ok && g_o2.c1 && g_o2.c2 && g_o2.c3 && g_o2.c4 && g_o2.c5 && g_o2.c6) {
        SuiteGrades g_san = evaluate_worker(
            bin_san, run_dir,
            {"ASAN_OPTIONS=detect_leaks=1:abort_on_error=1", "UBSAN_OPTIONS=halt_on_error=1"},
            35000);
        c7 = (g_san.rpc_ok && g_san.c1 && g_san.c2 && g_san.c3 && g_san.c4 && g_san.c5 && g_san.c6);
    }

    auto b01 = [](bool v) { return std::string(v ? "1" : "0"); };
    auto br = run_proc(bend_bin,
                       {bend_bin, "tier2-grade", b01(g_o2.rpc_ok),
                        b01(g_o2.c1), b01(g_o2.c2), b01(g_o2.c3),
                        b01(g_o2.c4), b01(g_o2.c5), b01(g_o2.c6), b01(c7)},
                       "", false, 15);
    bool final_ok = (br.rc == 0 && !br.output.empty() && br.output[0] == '1');

    remove_tree(tmp_dir);
    std::ostringstream js;
    js << "{"
       << "\"nonce_ok\":" << (g_o2.rpc_ok ? "true" : "false") << ","
       << "\"c1_3peer_shared_policy\":" << (g_o2.c1 ? "true" : "false") << ","
       << "\"c2_alpha_hpack_and_headers\":" << (g_o2.c2 ? "true" : "false") << ","
       << "\"c3_beta_ingress_window_and_trailers\":" << (g_o2.c3 ? "true" : "false") << ","
       << "\"c4_gamma_rfc7541_evict_and_hop_guard\":" << (g_o2.c4 ? "true" : "false") << ","
       << "\"c5_quantum_and_padding_invariants\":" << (g_o2.c5 ? "true" : "false") << ","
       << "\"c6_e2e_3stage_16stream_pipeline\":" << (g_o2.c6 ? "true" : "false") << ","
       << "\"c7_asan_ubsan_lsan\":" << (c7 ? "true" : "false")
       << "}";
    emit_fd3(final_ok, js.str());
    return 0;
}
