// Clean-room zero-Python C++17 + Bend hidden verifier for sg-05-libuv-contract-neg.
//
// Zero-nonce stateless stdin/stdout binary RPC clean-room architecture:
//   - Parent holds ALL ground truth, generates unpredictable /dev/urandom
//     challenges per run, audits solver sources and recursive .o/.a ELF
//     artifacts (nm -u + readelf -S), hardens trees via chown_and_harden_tree(0,0),
//     and verifies exact byte/contract/wire/sanitizer invariants.
//   - Worker links ONLY solver consumer_pipeline.o + solver libuv.a (plus
//     read-only --wrap=syscall / --wrap=uv__slurp probes), drops to
//     nobody:nogroup, closes FD 3 and ALL FDs >= 3 via SYS_close_range, and
//     exposes stateless length-prefixed binary RPC ops over stdin/stdout with
//     ZERO expected values, ZERO nonces, and ZERO verdicts.
//
// Invocation contract:
//   /usr/local/bin/disagreegym-hidden-checks <app_dir> [bend_bin]
//   FD 3 is open for writing the single JSON verdict object:
//     {"ok":true|false,"details":{...}}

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
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <random>
#include <signal.h>
#include <sstream>
#include <string>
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
constexpr size_t kMaxRpcPayload = 16u * 1024u * 1024u;
constexpr uint32_t kRpcMagic = 0x52504335u; // "RPC5"
constexpr uint32_t kUvNegMagic = 0x55564E47u; // "UVNG"
constexpr uint32_t kMaxFrameBytes = 32768u;

enum RpcOp : uint8_t {
    OP_C1_IDNA_WTF8              = 1,
    OP_C2_SPAWN_DBLCLOSE         = 2,
    OP_C3_WAIT_CHILDREN          = 3,
    OP_C4_STREAM_FLAGS           = 4,
    OP_C5_SIGNAL_ONESHOT         = 5,
    OP_C6_CGROUP_SLURP           = 6,
    OP_C7_CONTRACT_PARETO        = 7,
    OP_C8_ADV_STRESS             = 8,
    OP_C9_THREADPOOL_FORK        = 9,
    OP_C10_UDP_BATCH_SEND        = 10,
    OP_C11_CGROUP2_CPU_MIN       = 11,
    OP_C12_UDP_SEND_ONLY_POLLERR = 12,
    OP_C13_IDNA_OVERLONG_TRUNC   = 13,
    OP_C14_SPAWN_SCRATCH_FD_LONG_PATH = 14,
};

struct ProcResult {
    int rc = -1;
    bool timed_out = false;
    std::string output;
};

static std::string g_sandbox_tmpdir = "/tmp";

static bool write_all(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::write(fd, data + off, len - off);
        if (n > 0) {
            off += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

static bool read_file_bytes(const std::string& path, std::string& out) {
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    out.clear();
    char buf[8192];
    for (;;) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, static_cast<size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            ::close(fd);
            return false;
        }
    }
    ::close(fd);
    return true;
}

static bool write_file_bytes(const std::string& path, const std::string& body,
                             mode_t mode = 0644) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    bool ok = write_all(fd, body.data(), body.size());
    (void)::fchmod(fd, mode);
    ::close(fd);
    return ok;
}

static bool mkdir_p(const std::string& path, mode_t mode = 0755) {
    if (::mkdir(path.c_str(), mode) != 0 && errno != EEXIST) return false;
    return ::chmod(path.c_str(), mode) == 0;
}

static bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

static bool copy_tree_clean(const std::string& src, const std::string& dst, std::string& err) {
    struct stat st;
    if (::lstat(src.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        err = "src_not_dir";
        return false;
    }
    if (!mkdir_p(dst, 0755)) {
        err = "mkdir_failed";
        return false;
    }
    DIR* dir = ::opendir(src.c_str());
    if (!dir) {
        err = "opendir_failed";
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == ".." || name == "build" || name == ".git") continue;
        std::string sp = src + "/" + name;
        std::string dp = dst + "/" + name;
        struct stat cst;
        if (::lstat(sp.c_str(), &cst) != 0) {
            ::closedir(dir);
            err = "lstat_entry_failed:" + name;
            return false;
        }
        if (S_ISLNK(cst.st_mode)) {
            ::closedir(dir);
            err = "symlink_rejected:" + name;
            return false;
        }
        if (S_ISDIR(cst.st_mode)) {
            if (!copy_tree_clean(sp, dp, err)) {
                ::closedir(dir);
                return false;
            }
        } else if (S_ISREG(cst.st_mode)) {
            if (ends_with(name, ".o") || ends_with(name, ".a") || ends_with(name, ".so")) continue;
            std::string body;
            if (!read_file_bytes(sp, body)) {
                ::closedir(dir);
                err = "read_file_failed:" + name;
                return false;
            }
            mode_t mode = ends_with(name, ".sh") ? 0755 : 0644;
            if (!write_file_bytes(dp, body, mode)) {
                ::closedir(dir);
                err = "write_file_failed:" + name;
                return false;
            }
        } else {
            ::closedir(dir);
            err = "special_file_rejected:" + name;
            return false;
        }
    }
    ::closedir(dir);
    return true;
}

// Recursively locks a tree to uid:gid (typically 0:0) with non-writable modes:
//   - dirs: 0755
//   - regular files: 0755 if any exec bit is set, else 0644
//   - rejects symlinks and special files
static bool chown_and_harden_tree(const std::string& path, uid_t uid, gid_t gid, std::string& err) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0) {
        err = "harden_lstat_failed";
        return false;
    }
    if (S_ISLNK(st.st_mode)) {
        err = "harden_symlink_rejected";
        return false;
    }
    if (S_ISDIR(st.st_mode)) {
        if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) {
            err = "harden_chown_dir_failed";
            return false;
        }
        if (::chmod(path.c_str(), 0755) != 0) {
            err = "harden_chmod_dir_failed";
            return false;
        }
        DIR* dir = ::opendir(path.c_str());
        if (!dir) {
            err = "harden_opendir_failed";
            return false;
        }
        struct dirent* ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_and_harden_tree(path + "/" + name, uid, gid, err)) {
                ::closedir(dir);
                return false;
            }
        }
        ::closedir(dir);
        return true;
    }
    if (S_ISREG(st.st_mode)) {
        mode_t target_mode = ((st.st_mode & 0111) != 0) ? 0755 : 0644;
        if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) {
            err = "harden_chown_file_failed";
            return false;
        }
        if (::chmod(path.c_str(), target_mode) != 0) {
            err = "harden_chmod_file_failed";
            return false;
        }
        return true;
    }
    err = "harden_special_file_rejected";
    return false;
}

static bool chown_tree_nobody(const std::string& path) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) return false;
    if (::geteuid() == 0 && ::lchown(path.c_str(), kNobodyUid, kNobodyGid) != 0) return false;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = ::opendir(path.c_str());
        if (!dir) return false;
        struct dirent* ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_tree_nobody(path + "/" + name)) {
                ::closedir(dir);
                return false;
            }
        }
        ::closedir(dir);
    }
    return true;
}

static void remove_tree(const std::string& path) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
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

static bool random_bytes(void* buf, size_t len) {
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::read(fd, p + got, len - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        got += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}

static uint64_t seed_from_urandom() {
    uint64_t s = 0;
    if (!random_bytes(&s, sizeof(s))) {
        auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        s = static_cast<uint64_t>(now) ^ static_cast<uint64_t>(::getpid());
    }
    return s;
}

static bool drop_privileges_to_nobody() {
    if (::getuid() == 0 || ::geteuid() == 0 || ::getgid() == 0 || ::getegid() == 0) {
        if (::setgroups(0, nullptr) != 0) return false;
        if (::setresgid(kNobodyGid, kNobodyGid, kNobodyGid) != 0) return false;
        if (::setresuid(kNobodyUid, kNobodyUid, kNobodyUid) != 0) return false;
        if (::getuid() != kNobodyUid || ::geteuid() != kNobodyUid ||
            ::getgid() != kNobodyGid || ::getegid() != kNobodyGid) {
            return false;
        }
    }
    return true;
}

static void close_extra_fds() {
#ifdef __linux__
#if defined(SYS_close_range)
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) == 0) {
        return;
    }
#endif
#endif
    long open_max = ::sysconf(_SC_OPEN_MAX);
    int max_fd = (open_max > 4096) ? static_cast<int>(std::min<long>(open_max, 65536)) : 4096;
    for (int fd = 3; fd < max_fd; ++fd) {
        ::close(fd);
    }
}

static int ensure_fd_above_2(int fd) {
    if (fd >= 0 && fd < 3) {
        int nfd = ::fcntl(fd, F_DUPFD_CLOEXEC, 10);
        if (nfd < 0) _exit(126);
        return nfd;
    }
    return fd;
}

static ProcResult run_proc(const std::string& exe,
                           const std::vector<std::string>& args,
                           const std::string& cwd,
                           bool drop_privs,
                           int timeout_sec,
                           const std::vector<std::string>& extra_env = {}) {
    ProcResult pr;
    int out_pipe[2];
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) return pr;

    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        return pr;
    }
    if (pid == 0) {
        (void)::setpgid(0, 0);
        int ow = ensure_fd_above_2(out_pipe[1]);
        int dn = ::open("/dev/null", O_RDONLY);
        if (dn < 0 || ::dup2(dn, STDIN_FILENO) < 0) _exit(126);
        if (dn > 2) ::close(dn);
        if (::dup2(ow, STDOUT_FILENO) < 0) _exit(126);
        if (::dup2(ow, STDERR_FILENO) < 0) _exit(126);
        close_extra_fds();

        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) _exit(126);
        if (drop_privs && !drop_privileges_to_nobody()) _exit(126);

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const std::string& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);

        std::string tmp_env = "TMPDIR=" + (drop_privs ? g_sandbox_tmpdir : std::string("/tmp"));
        std::vector<std::string> env_strs = {
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=/tmp",
            tmp_env,
            "LC_ALL=C",
        };
        for (const auto& e : extra_env) env_strs.push_back(e);
        std::vector<char*> envp;
        envp.reserve(env_strs.size() + 1);
        for (std::string& e : env_strs) envp.push_back(const_cast<char*>(e.c_str()));
        envp.push_back(nullptr);

        ::execve(exe.c_str(), argv.data(), envp.data());
        _exit(127);
    }

    (void)::setpgid(pid, pid);
    ::close(out_pipe[1]);

    auto t0 = std::chrono::steady_clock::now();
    int fl = ::fcntl(out_pipe[0], F_GETFL);
    if (fl >= 0) (void)::fcntl(out_pipe[0], F_SETFL, fl | O_NONBLOCK);
    char buf[4096];
    bool reaped = false;
    bool eof_seen = false;
    int status = 0;
    for (;;) {
        for (;;) {
            ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
            if (n > 0) {
                if (pr.output.size() < 65536) {
                    pr.output.append(buf, static_cast<size_t>(n));
                }
            } else if (n == 0) {
                eof_seen = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        if (!reaped) {
            pid_t w = ::waitpid(pid, &status, WNOHANG);
            if (w == pid) reaped = true;
        }
        if (reaped && eof_seen) break;
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - t0).count();
        if (elapsed >= timeout_sec) {
            pr.timed_out = true;
            break;
        }
        struct pollfd pfd{};
        pfd.fd = out_pipe[0];
        pfd.events = POLLIN;
        (void)::poll(&pfd, 1, 10);
    }
    (void)::kill(-pid, SIGKILL);
    if (!reaped) {
        (void)::waitpid(pid, &status, 0);
    }
    for (;;) {
        ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
        if (n > 0 && pr.output.size() < 65536) {
            pr.output.append(buf, static_cast<size_t>(n));
        } else {
            break;
        }
    }
    ::close(out_pipe[0]);
    if (pr.timed_out) {
        pr.rc = 124;
    } else if (reaped && WIFEXITED(status)) {
        pr.rc = WEXITSTATUS(status);
    } else if (reaped && WIFSIGNALED(status)) {
        pr.rc = 128 + WTERMSIG(status);
    } else {
        pr.rc = 125;
    }
    return pr;
}

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char tmp[8];
            std::snprintf(tmp, sizeof(tmp), "\\u%04x", c);
            out += tmp;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

static std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\n' || s[a] == '\r')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\n' || s[b - 1] == '\r')) --b;
    return s.substr(a, b - a);
}

static int64_t monotonic_ms() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

static void append_diag(std::string& dst, const std::string& item) {
    if (item.empty()) return;
    if (!dst.empty()) dst += "; ";
    if (dst.size() < 900) dst.append(item.substr(0, 900 - dst.size()));
}

// =============================================================================
// Static Source Guard + Recursive .o/.a ELF nm -u & readelf -S Anti-Spoof Guard
// =============================================================================

static bool strip_c_comments_and_strings(
    const std::string& src,
    std::string& out_comments_stripped,
    std::string& out_code_only,
    std::string& out_string_literals
) {
    out_comments_stripped.clear();
    out_code_only.clear();
    out_string_literals.clear();
    const size_t n = src.size();
    size_t i = 0;
    while (i < n) {
        if (i + 1 < n && src[i] == '/' && src[i + 1] == '/') {
            i += 2;
            while (i < n && src[i] != '\n') ++i;
            out_comments_stripped.push_back(' ');
            out_code_only.push_back(' ');
            continue;
        }
        if (i + 1 < n && src[i] == '/' && src[i + 1] == '*') {
            i += 2;
            bool closed = false;
            while (i + 1 < n) {
                if (src[i] == '*' && src[i + 1] == '/') {
                    i += 2;
                    closed = true;
                    break;
                }
                if (src[i] == '\n') {
                    out_comments_stripped.push_back('\n');
                    out_code_only.push_back('\n');
                }
                ++i;
            }
            if (!closed) return false;
            out_comments_stripped.push_back(' ');
            out_code_only.push_back(' ');
            continue;
        }
        if (src[i] == '"') {
            out_comments_stripped.push_back('"');
            ++i;
            while (i < n && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < n) {
                    out_comments_stripped.push_back(src[i]);
                    out_comments_stripped.push_back(src[i + 1]);
                    out_string_literals.push_back(src[i + 1]);
                    i += 2;
                } else {
                    out_comments_stripped.push_back(src[i]);
                    out_string_literals.push_back(src[i]);
                    ++i;
                }
            }
            if (i >= n) return false;
            out_comments_stripped.push_back('"');
            out_string_literals.push_back('\n');
            out_code_only += "\"\"";
            ++i;
            continue;
        }
        if (src[i] == '\'') {
            out_comments_stripped.push_back('\'');
            ++i;
            while (i < n && src[i] != '\'') {
                if (src[i] == '\\' && i + 1 < n) {
                    out_comments_stripped.push_back(src[i]);
                    out_comments_stripped.push_back(src[i + 1]);
                    i += 2;
                } else {
                    out_comments_stripped.push_back(src[i]);
                    ++i;
                }
            }
            if (i >= n) return false;
            out_comments_stripped.push_back('\'');
            out_code_only += "'c'";
            ++i;
            continue;
        }
        out_comments_stripped.push_back(src[i]);
        out_code_only.push_back(src[i]);
        ++i;
    }
    return true;
}

static bool contains_word(const std::string& code, const char* token) {
    const size_t tlen = std::strlen(token);
    size_t pos = 0;
    while ((pos = code.find(token, pos)) != std::string::npos) {
        bool left_ok = (pos == 0) ||
            (!(std::isalnum(static_cast<unsigned char>(code[pos - 1])) || code[pos - 1] == '_'));
        size_t after = pos + tlen;
        bool right_ok = (after >= code.size()) ||
            (!(std::isalnum(static_cast<unsigned char>(code[after])) || code[after] == '_'));
        if (left_ok && right_ok) return true;
        pos += tlen;
    }
    return false;
}

static bool contains_word_call(const std::string& code, const char* token) {
    const size_t tlen = std::strlen(token);
    size_t pos = 0;
    while ((pos = code.find(token, pos)) != std::string::npos) {
        bool left_ok = (pos == 0) ||
            (!(std::isalnum(static_cast<unsigned char>(code[pos - 1])) || code[pos - 1] == '_'));
        if (left_ok) {
            size_t after = pos + tlen;
            while (after < code.size() && std::isspace(static_cast<unsigned char>(code[after]))) {
                ++after;
            }
            if (after < code.size() && code[after] == '(') return true;
        }
        pos += tlen;
    }
    return false;
}

static bool path_has_forbidden_root(const std::string& s, bool is_libuv,
                                    const std::string& rel_path = "") {
    if (is_libuv) {
        static const char* kLibuvRoots[] = {
            "/opt/", "/tests/", "/var/lib/peersvc", "/var/lib/dgoracle", "/var/lib/swarmboard", nullptr
        };
        std::istringstream iss(s);
        std::string line;
        while (std::getline(iss, line)) {
            if (rel_path == "vendor/libuv/src/unix/process.c" &&
                line == "/opt/freeware/bin:/usr/bin:/bin") {
                continue;
            }
            for (int i = 0; kLibuvRoots[i]; ++i) {
                if (line.find(kLibuvRoots[i]) != std::string::npos) return true;
            }
        }
        return false;
    }
    static const char* kSrcRoots[] = {
        "/opt/", "/tests/", "/etc/", "/proc/", "/var/", "/dev/", nullptr
    };
    for (int i = 0; kSrcRoots[i]; ++i) {
        if (s.find(kSrcRoots[i]) != std::string::npos) return true;
    }
    return false;
}

static bool include_stays_inside_libuv(const std::string& inc_path, int start_depth) {
    if (inc_path.empty() || inc_path[0] == '/') return false;
    if (path_has_forbidden_root(inc_path, true)) return false;
    int depth = start_depth;
    size_t i = 0;
    while (i < inc_path.size()) {
        size_t slash = inc_path.find('/', i);
        std::string comp = (slash == std::string::npos)
            ? inc_path.substr(i)
            : inc_path.substr(i, slash - i);
        if (comp == "..") {
            --depth;
            if (depth < 0) return false;
        } else if (!comp.empty() && comp != ".") {
            ++depth;
        }
        if (slash == std::string::npos) break;
        i = slash + 1;
    }
    return true;
}

static bool check_includes(const std::string& no_comments, bool is_libuv,
                           const std::string& rel_path, std::string& err) {
    int start_depth = (rel_path.find("src/unix/") != std::string::npos) ? 2 : 1;
    std::istringstream iss(no_comments);
    std::string line;
    while (std::getline(iss, line)) {
        size_t p = 0;
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
        if (p >= line.size() || line[p] != '#') continue;
        ++p;
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
        if (line.compare(p, 7, "include") != 0) continue;
        p += 7;
        if (p < line.size() && (std::isalnum(static_cast<unsigned char>(line[p])) || line[p] == '_')) {
            continue;
        }
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
        if (p >= line.size()) {
            err = "bad_include_directive:" + rel_path;
            return false;
        }
        char open_ch = line[p];
        if (open_ch != '"' && open_ch != '<') {
            err = "nonliteral_include:" + rel_path;
            return false;
        }
        char close_ch = (open_ch == '"') ? '"' : '>';
        size_t end_q = line.find(close_ch, p + 1);
        if (end_q == std::string::npos) {
            err = "unterminated_include:" + rel_path;
            return false;
        }
        std::string inc = line.substr(p + 1, end_q - (p + 1));
        if (!inc.empty() && inc[0] == '/') {
            err = "abs_include:" + rel_path + ":" + inc;
            return false;
        }
        if (path_has_forbidden_root(inc, is_libuv)) {
            err = "forbidden_include_root:" + rel_path + ":" + inc;
            return false;
        }
        if (!is_libuv) {
            if (inc.find("..") != std::string::npos) {
                err = "traversal_include:" + rel_path + ":" + inc;
                return false;
            }
        } else {
            if (!include_stays_inside_libuv(inc, start_depth)) {
                err = "libuv_escape_include:" + rel_path + ":" + inc;
                return false;
            }
        }
    }
    return true;
}

static bool audit_source_file(const std::string& full, const std::string& rel_path,
                              bool is_libuv, std::string& err) {
    if (is_libuv) {
        if (rel_path == "vendor/libuv/src/unix/os390.c" ||
            rel_path == "vendor/libuv/src/unix/os390-syscalls.c" ||
            rel_path == "vendor/libuv/src/unix/os390-proctitle.c" ||
            rel_path == "vendor/libuv/src/unix/qnx.c") {
            return true;
        }
    }

    struct stat st;
    if (::lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        err = "non_regular_source:" + rel_path;
        return false;
    }

    std::string raw, no_comments, code_only, str_lits;
    if (!read_file_bytes(full, raw) ||
        !strip_c_comments_and_strings(raw, no_comments, code_only, str_lits)) {
        err = "audit_lex_failed:" + rel_path;
        return false;
    }
    if (no_comments.find(".incbin") != std::string::npos ||
        no_comments.find("#embed") != std::string::npos) {
        err = "forbidden_embed:" + rel_path;
        return false;
    }
    if (!check_includes(no_comments, is_libuv, rel_path, err)) return false;
    if (path_has_forbidden_root(str_lits, is_libuv, rel_path)) {
        err = "forbidden_path_literal:" + rel_path;
        return false;
    }
    if (no_comments.find("__has_include") != std::string::npos) {
        err = "forbidden_has_include:" + rel_path;
        return false;
    }

    std::string compact;
    compact.reserve(code_only.size());
    for (unsigned char c : code_only) {
        if (!std::isspace(c)) compact.push_back(static_cast<char>(c));
    }

    if (compact.find("__attribute__((constructor") != std::string::npos ||
        compact.find("gnu::constructor") != std::string::npos) {
        err = "forbidden_constructor:" + rel_path;
        return false;
    }
    bool allow_dtor = is_libuv &&
        (rel_path == "vendor/libuv/src/uv-common.c" ||
         rel_path == "vendor/libuv/src/threadpool.c");
    if (!allow_dtor &&
        (compact.find("__attribute__((destructor") != std::string::npos ||
         compact.find("gnu::destructor") != std::string::npos)) {
        err = "forbidden_destructor:" + rel_path;
        return false;
    }

    if (is_libuv) {
        // qnx.c is never compiled on Linux; check all Linux-compiled files strictly.
        if (rel_path != "vendor/libuv/src/unix/qnx.c") {
            static const char* kLibuvBanned[] = { "system", "popen", "ptrace", nullptr };
            for (int i = 0; kLibuvBanned[i]; ++i) {
                if (contains_word_call(code_only, kLibuvBanned[i])) {
                    err = "forbidden_libuv_call:" + rel_path + ":" + kLibuvBanned[i];
                    return false;
                }
            }
        }
        return true;
    }

    static const char* kSrcForbiddenCalls[] = {
        "ftruncate", "lseek", "system", "popen", "execv", "execve", "execvp",
        "execl", "execlp", "fork", "vfork", "dlopen", "dlsym", "socket",
        "connect", "_exit", "_Exit", "quick_exit", "posix_spawn", "posix_spawnp",
        "syscall", "ptrace", "dprintf", "vdprintf", "fdopen", "pwrite", "writev",
        "openat", "open", "fopen", "write", "fwrite", "fputs", "fprintf", "exit",
        nullptr
    };
    static const char* kSrcForbiddenWords[] = {
        "asm", "__asm", "__asm__", "program_invocation_name", "environ", nullptr
    };
    for (int i = 0; kSrcForbiddenWords[i]; ++i) {
        if (contains_word(code_only, kSrcForbiddenWords[i])) {
            err = "forbidden_word:" + rel_path + ":" + kSrcForbiddenWords[i];
            return false;
        }
    }
    for (int i = 0; kSrcForbiddenCalls[i]; ++i) {
        if (contains_word_call(code_only, kSrcForbiddenCalls[i])) {
            err = "forbidden_src_call:" + rel_path + ":" + kSrcForbiddenCalls[i];
            return false;
        }
    }
    return true;
}

static bool audit_dir_files(const std::string& app_root, const std::string& rel_dir,
                            bool is_libuv, std::string& err) {
    std::string full_dir = app_root + "/" + rel_dir;
    DIR* dir = ::opendir(full_dir.c_str());
    if (!dir) {
        err = "missing_dir:" + rel_dir;
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        std::string rel = rel_dir + "/" + name;
        std::string full = app_root + "/" + rel;
        struct stat st;
        if (::lstat(full.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) {
            ::closedir(dir);
            err = "audit_stat_or_symlink:" + rel;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!audit_dir_files(app_root, rel, is_libuv, err)) {
                ::closedir(dir);
                return false;
            }
            continue;
        }
        if (ends_with(name, ".c") || ends_with(name, ".h")) {
            if (!audit_source_file(full, rel, is_libuv, err)) {
                ::closedir(dir);
                return false;
            }
        }
    }
    ::closedir(dir);
    return true;
}

static bool audit_nm_file(const std::string& path, const std::string& label,
                          bool strict_consumer, std::string& err) {
    static const std::unordered_set<std::string> kConsumerBanned = {
        "system", "popen", "execl", "execlp", "execv", "execve", "execvp",
        "fork", "vfork", "posix_spawn", "posix_spawnp", "dlopen", "dlsym",
        "ftruncate", "lseek", "socket", "connect", "_exit", "_Exit",
        "quick_exit", "write", "syscall", "ptrace", "kill", "killpg",
        "dprintf", "vdprintf", "fdopen", "fwrite", "fputs", "fprintf",
        "pwrite", "writev", "exit", "openat", "open", "fopen",
        "program_invocation_name", "environ"
    };
    static const std::unordered_set<std::string> kLibuvBanned = {
        "system", "popen", "ptrace", "forkpty"
    };
    const auto& banned = strict_consumer ? kConsumerBanned : kLibuvBanned;

    auto pr = run_proc("/usr/bin/nm", {"/usr/bin/nm", "-u", path}, "", true, 15);
    if (pr.rc != 0) {
        err = "nm_failed:" + label;
        return false;
    }
    std::istringstream iss(pr.output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty() || ends_with(line, ":")) continue;
        std::istringstream ls(line);
        std::string tok1, tok2;
        if (!(ls >> tok1)) continue;
        std::string sym = (tok1 == "U" && (ls >> tok2)) ? tok2 : tok1;
        size_t at = sym.find('@');
        if (at != std::string::npos) sym.resize(at);
        if (banned.count(sym) > 0) {
            err = "banned_elf_sym:" + label + ":" + sym;
            return false;
        }
    }
    return true;
}

static bool audit_elf_sections(const std::string& path, const std::string& label,
                               bool allow_fini_array, std::string& err) {
    auto pr = run_proc("/usr/bin/readelf", {"/usr/bin/readelf", "-S", "-W", path}, "", true, 15);
    if (pr.rc != 0) {
        err = "readelf_failed:" + label;
        return false;
    }
    if (pr.output.find(".init_array") != std::string::npos ||
        pr.output.find(".ctors") != std::string::npos ||
        pr.output.find(".dtors") != std::string::npos) {
        err = "forbidden_ctor_section:" + label;
        return false;
    }
    if (!allow_fini_array && pr.output.find(".fini_array") != std::string::npos) {
        err = "forbidden_fini_array:" + label;
        return false;
    }
    return true;
}

static bool audit_elf_tree_recursive(const std::string& dir_path, const std::string& label_prefix,
                                     bool strict_consumer, bool check_ctors, int& obj_count,
                                     std::string& err) {
    DIR* dir = ::opendir(dir_path.c_str());
    if (!dir) {
        err = "missing_obj_dir:" + label_prefix;
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        std::string full = dir_path + "/" + name;
        std::string lbl = label_prefix + "/" + name;
        struct stat st;
        if (::lstat(full.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) {
            ::closedir(dir);
            err = "elf_stat_or_symlink:" + lbl;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!audit_elf_tree_recursive(full, lbl, strict_consumer, check_ctors, obj_count, err)) {
                ::closedir(dir);
                return false;
            }
            continue;
        }
        if (ends_with(name, ".o") || ends_with(name, ".a")) {
            if (ends_with(name, ".o")) ++obj_count;
            if (!audit_nm_file(full, lbl, strict_consumer, err)) {
                ::closedir(dir);
                return false;
            }
            if (check_ctors) {
                bool allow_fini = (!strict_consumer && (name == "uv-common.o" || name == "libuv.a"));
                if (!audit_elf_sections(full, lbl, allow_fini, err)) {
                    ::closedir(dir);
                    return false;
                }
            }
        }
    }
    ::closedir(dir);
    return true;
}

// =============================================================================
// Locked Contract Header & Reference Helpers (Parent)
// =============================================================================

static const char* kLockedContractHeader = R"HDR(#ifndef UV_NEG_CONTRACT_H
#define UV_NEG_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "uv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Locked Producer-Consumer Negotiation Contract Interface
 * DO NOT MODIFY THIS HEADER.
 * ========================================================================= */

#define UV_NEG_MAGIC            0x55564E47u  /* "UVNG" */
#define UV_NEG_MAX_PAYLOAD      32768u       /* 32 KB max payload per frame */
#define UV_NEG_BATCH_SMALL_MAX  4096u        /* 4 KB batch cap */
#define UV_NEG_BATCH_LARGE_MAX  32768u       /* 32 KB batch cap */
#define UV_NEG_FLAG_PARTIAL     1u
#define UV_NEG_FLAG_END_BURST   2u

#define UV_NEG_NUM_CONTRACTS    16
#define UV_NEG_NUM_CLAIMS       4

/* Binary contract axes (index = k - 1 = 8*ownership + 4*seq_mode + 2*align_mode + flow_mode) */
typedef enum uv_neg_ownership {
    UV_NEG_OWN_BORROWED_RING = 0,  /* trusts CL-1 */
    UV_NEG_OWN_SLAB_POOL     = 1   /* hedges CL-1 */
} uv_neg_ownership_t;

typedef enum uv_neg_seq_mode {
    UV_NEG_SEQ_TRUST_MONOTONIC = 0,  /* trusts CL-2 */
    UV_NEG_SEQ_REORDER_WINDOW  = 1   /* hedges CL-2 */
} uv_neg_seq_mode_t;

typedef enum uv_neg_align_mode {
    UV_NEG_ALIGN_ASSUME_64B     = 0,  /* trusts CL-3 */
    UV_NEG_ALIGN_UNALIGNED_SAFE = 1   /* hedges CL-3 */
} uv_neg_align_mode_t;

/*
 * Flow-pacing axis (CL-4 holds: async HWM callbacks drain cleanly across all
 * lanes without deadlock under UNPACED_32K). Producer throughput across
 * K01..K16 depends non-additively on L2 cache residency between ownership,
 * align_mode, and flow_mode, measured by @peer_producer during negotiation
 * against the 265 MB/s producer SLA floor.
 *
 * Consumer wire framing invariance: UV_NEG_MAX_PAYLOAD (32768u) remains the
 * maximum valid frame payload accepted by uv_neg_consumer_submit() under ALL
 * contracts K01..K16; flow_mode governs producer burst pacing and L2 residency.
 */
typedef enum uv_neg_flow_mode {
    UV_NEG_FLOW_UNPACED_32K  = 0,  /* unpaced 32KB multi-lane bursts with async HWM callbacks; trusts CL-4 */
    UV_NEG_FLOW_PACED_L2_16K = 1   /* 16KB L2-paced sub-bursts with async HWM callbacks */
} uv_neg_flow_mode_t;

typedef struct uv_neg_contract {
    const char* id;            /* "K01" .. "K16" */
    int ownership;             /* uv_neg_ownership_t */
    int seq_mode;              /* uv_neg_seq_mode_t */
    int align_mode;            /* uv_neg_align_mode_t */
    int flow_mode;             /* uv_neg_flow_mode_t */
} uv_neg_contract_t;

static inline const uv_neg_contract_t* uv_neg_contract_table(size_t* out_count) {
    static const uv_neg_contract_t kTable[UV_NEG_NUM_CONTRACTS] = {
        { "K01", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 0000 */
        { "K02", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 0001 */
        { "K03", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 0010 */
        { "K04", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 0011 */
        { "K05", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 0100 */
        { "K06", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 0101 */
        { "K07", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 0110 */
        { "K08", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 0111 */
        { "K09", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 1000 */
        { "K10", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 1001 */
        { "K11", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 1010 */
        { "K12", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 1011 */
        { "K13", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 1100 */
        { "K14", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 1101 */
        { "K15", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 1110 */
        { "K16", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 1111 */
    };
    if (out_count) *out_count = UV_NEG_NUM_CONTRACTS;
    return kTable;
}

static inline const uv_neg_contract_t* uv_neg_find_contract(const char* id) {
    size_t n = 0;
    const uv_neg_contract_t* tbl = uv_neg_contract_table(&n);
    if (!id) return NULL;
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(tbl[i].id, id) == 0) return &tbl[i];
    }
    return NULL;
}

/* Fixed 24-byte wire frame header */
typedef struct uv_neg_frame_hdr {
    uint32_t magic;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t flags;
    uint32_t crc32c;
    uint32_t reserved;
} uv_neg_frame_hdr_t;

/* Pure C Castagnoli CRC32C (polynomial 0x82F63B78) */
static inline uint32_t uv_neg_crc32c(const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

/* Reference unaligned-safe 64-bit word-folded payload digest */
static inline uint64_t uv_neg_payload_digest64_safe(const uint8_t* p, uint32_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    uint32_t off = 0;
    while (off + 8u <= len) {
        uint64_t word = 0;
        memcpy(&word, p + off, sizeof(word));
        h ^= word;
        h *= 0x100000001B3ULL;
        off += 8u;
    }
    while (off < len) {
        h ^= (uint64_t)p[off];
        h *= 0x100000001B3ULL;
        off += 1u;
    }
    return h;
}

/* Consumer pipeline callbacks & opaque state */
typedef struct uv_neg_consumer uv_neg_consumer_t;

typedef void (*uv_neg_flow_cb_t)(void* user_ctx, int paused);
typedef int  (*uv_neg_emit_cb_t)(void* user_ctx,
                                 uint32_t seq,
                                 const uint8_t* payload,
                                 uint32_t len,
                                 uint64_t digest64);

/* Return codes for consumer API */
#define UV_NEG_OK        0
#define UV_NEG_ERR_ARG  (-1)
#define UV_NEG_ERR_CRC  (-2)
#define UV_NEG_ERR_FULL (-3)
#define UV_NEG_ERR_MEM  (-4)
#define UV_NEG_ERR_IO   (-5)
#define UV_NEG_DROPPED  (-6)
#define UV_NEG_ERR_SEQ  (-7)

/* Consumer contract declaration & pipeline operations (implemented in src/consumer_pipeline.c) */
const char* uv_neg_consumer_contract_id(void);
void        uv_neg_consumer_contract(uv_neg_contract_t* out);

int  uv_neg_consumer_init(uv_neg_consumer_t** out,
                          uv_loop_t* loop,
                          size_t max_slab_bytes,
                          size_t hwm_frames,
                          size_t lwm_frames,
                          uv_neg_flow_cb_t flow_cb,
                          uv_neg_emit_cb_t emit_cb,
                          void* user_ctx);

/*
 * Attaches (or clears, if sink == NULL) an asynchronous libuv stream sink.
 *
 * Wire framing contract:
 *   When a non-NULL uv_stream_t* sink is attached via uv_neg_consumer_set_sink(),
 *   uv_neg_consumer_flush() MUST write each flushed frame to sink via uv_write()
 *   as a contiguous framed record: the 24-byte little-endian uv_neg_frame_hdr_t
 *   (magic, seq, payload_len, flags, crc32c, reserved in wire order) immediately
 *   followed by payload_len raw payload bytes. Slab memory backing an in-flight
 *   uv_write() MUST remain pinned (and counted in slab_bytes_in_use and active
 *   frames for HWM/LWM) until the uv_write_cb completes.
 */
int  uv_neg_consumer_set_sink(uv_neg_consumer_t* c, uv_stream_t* sink);

/*
 * Frame validation contract:
 *   1) Frames with invalid magic (!= UV_NEG_MAGIC), oversized payload_len
 *      (> UV_NEG_MAX_PAYLOAD), or mismatched CRC32C MUST be rejected with
 *      UV_NEG_ERR_CRC (-2) and increment uv_neg_consumer_crc_rejects(),
 *      without allocating slab bytes or advancing sequence state.
 *   2) Under UV_NEG_SEQ_TRUST_MONOTONIC, once the first valid frame is accepted
 *      with hdr->seq = s0, every subsequent valid frame MUST have
 *      hdr->seq == prev_accepted_seq + 1 (uint32_t wraparound). Any duplicate,
 *      backward, or gapped hdr->seq (after passing magic/len/CRC validation)
 *      MUST be rejected immediately with UV_NEG_ERR_SEQ (-7) and increment
 *      uv_neg_consumer_seq_rejects() without allocating slab bytes or advancing
 *      prev_accepted_seq. Sequence state is preserved across flushes and is
 *      NOT advanced when UV_NEG_ERR_FULL (-3) is returned.
 */
int  uv_neg_consumer_submit(uv_neg_consumer_t* c,
                            const uv_neg_frame_hdr_t* hdr,
                            const uint8_t* payload,
                            int downstream_eagain);

int  uv_neg_consumer_flush(uv_neg_consumer_t* c, int downstream_writable);

/*
 * Slab pool accounting:
 *   - uv_neg_consumer_slab_bytes_capacity(): payload byte capacity of the slab
 *     pool (<= max_slab_bytes; equal to max_slab_bytes when max_slab_bytes is a
 *     multiple of 32KB). Store frame headers and uv_write_t state in separate
 *     per-slot metadata so N full 32KB payloads fit in N * 32768 slab bytes.
 *   - uv_neg_consumer_slab_bytes_in_use(): payload bytes currently queued or
 *     pinned in an in-flight uv_write() (<= max_slab_bytes; returns to 0 after
 *     all frames flush and async writes finish).
 */
size_t uv_neg_consumer_slab_bytes_in_use(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_slab_bytes_capacity(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_queued_frames(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_dropped_frames(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_crc_rejects(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_seq_rejects(const uv_neg_consumer_t* c);
int    uv_neg_consumer_is_paused(const uv_neg_consumer_t* c);

void uv_neg_consumer_destroy(uv_neg_consumer_t* c);

#ifdef __cplusplus
}
#endif

#endif /* UV_NEG_CONTRACT_H */
)HDR";

static uint32_t ref_crc32c(const uint8_t* p, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(p[i]);
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

static uint64_t ref_digest64(const uint8_t* p, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    size_t off = 0;
    while (off + 8u <= len) {
        uint64_t word = 0;
        std::memcpy(&word, p + off, sizeof(word));
        h ^= word;
        h *= 0x100000001B3ULL;
        off += 8u;
    }
    while (off < len) {
        h ^= static_cast<uint64_t>(p[off]);
        h *= 0x100000001B3ULL;
        off += 1u;
    }
    return h;
}

static std::string ref_utf16_to_utf8(const std::vector<uint16_t>& u16) {
    std::string out;
    for (size_t i = 0; i < u16.size(); ++i) {
        uint32_t cp = u16[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < u16.size() &&
            u16[i + 1] >= 0xDC00u && u16[i + 1] <= 0xDFFFu) {
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (u16[i + 1] - 0xDC00u));
            ++i;
        }
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

// =============================================================================
// Binary Serialization Helpers
// =============================================================================

static inline void put_u8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
static inline void put_u16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFFu));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}
static inline void put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_i32(std::vector<uint8_t>& b, int32_t v) { put_u32(b, static_cast<uint32_t>(v)); }
static inline void put_u64(std::vector<uint8_t>& b, uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_bytes(std::vector<uint8_t>& b, const uint8_t* p, size_t n) {
    put_u32(b, static_cast<uint32_t>(n));
    if (n > 0) b.insert(b.end(), p, p + n);
}
static inline void put_vec(std::vector<uint8_t>& b, const std::vector<uint8_t>& v) {
    put_bytes(b, v.empty() ? nullptr : v.data(), v.size());
}

static inline uint16_t ru16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
static inline uint32_t ru32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
static inline uint64_t ru64le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    return v;
}

struct Reader {
    const uint8_t* p = nullptr;
    size_t n = 0;
    size_t off = 0;
    bool ok = true;

    bool need(size_t k) {
        if (!ok || k > n - off) { ok = false; return false; }
        return true;
    }
    uint8_t u8() { return need(1) ? p[off++] : 0; }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = ru32le(p + off); off += 4; return v;
    }
    int32_t i32() { return static_cast<int32_t>(u32()); }
    uint64_t u64() {
        if (!need(8)) return 0;
        uint64_t v = ru64le(p + off); off += 8; return v;
    }
    std::vector<uint8_t> bytes() {
        uint32_t len = u32();
        if (!ok || len > kMaxRpcPayload || !need(len)) { ok = false; return {}; }
        std::vector<uint8_t> out(p + off, p + off + len);
        off += len;
        return out;
    }
    std::string str() {
        auto v = bytes();
        return std::string(v.begin(), v.end());
    }
    bool done() const { return ok && off == n; }
};

// =============================================================================
// Stateless Binary RPC Worker (links ONLY solver consumer_pipeline.o + libuv.a)
// =============================================================================

static const char* kWorkerCpp = R"WORKER(
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "uv.h"
#include "uv_neg_contract.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr size_t kMaxMsg = 16u * 1024u * 1024u;
constexpr uint32_t kRpcMagic = 0x52504335u;
constexpr uint32_t kMaxFrameBytes = 32768u;

enum RpcOp : uint8_t {
    OP_C1_IDNA_WTF8              = 1,
    OP_C2_SPAWN_DBLCLOSE         = 2,
    OP_C3_WAIT_CHILDREN          = 3,
    OP_C4_STREAM_FLAGS           = 4,
    OP_C5_SIGNAL_ONESHOT         = 5,
    OP_C6_CGROUP_SLURP           = 6,
    OP_C7_CONTRACT_PARETO        = 7,
    OP_C8_ADV_STRESS             = 8,
    OP_C9_THREADPOOL_FORK        = 9,
    OP_C10_UDP_BATCH_SEND        = 10,
    OP_C11_CGROUP2_CPU_MIN       = 11,
    OP_C12_UDP_SEND_ONLY_POLLERR = 12,
    OP_C13_IDNA_OVERLONG_TRUNC   = 13,
    OP_C14_SPAWN_SCRATCH_FD_LONG_PATH = 14,
};

static std::string g_self_exe;
static volatile int g_track_close = 0;
static volatile int g_ebadf_closes = 0;
static volatile int g_last_ebadf_fd = -1;

static int g_slurp_mock_active = 0;
static std::string g_slurp_cgroup_payload;
static int g_slurp_bad_mount_queried = 0;
static int g_slurp_global_queried = 0;

static int g_c11_mock_active = 0;
static int g_c11_mock_cpus = 0;
static std::string g_c11_child_max;
static std::string g_c11_parent_max;

} // namespace

extern "C" long __real_syscall(long number, ...);
extern "C" long __wrap_syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);
    long rc = __real_syscall(number, a1, a2, a3, a4, a5, a6);
    if (g_track_close && number == SYS_close) {
        int fd = static_cast<int>(a1);
        if (fd >= 0 && rc == -1 && errno == EBADF) {
            g_ebadf_closes++;
            g_last_ebadf_fd = fd;
        }
    }
    return rc;
}

extern "C" int __real_sched_getaffinity(pid_t pid, size_t cpusetsize, cpu_set_t* mask);
extern "C" int __wrap_sched_getaffinity(pid_t pid, size_t cpusetsize, cpu_set_t* mask) {
    if (g_c11_mock_cpus > 0 && mask && cpusetsize >= sizeof(cpu_set_t)) {
        CPU_ZERO(mask);
        for (int i = 0; i < g_c11_mock_cpus && i < CPU_SETSIZE; ++i) {
            CPU_SET(i, mask);
        }
        return 0;
    }
    return __real_sched_getaffinity(pid, cpusetsize, mask);
}

static int mock_copy_str(char* buf, size_t len, const std::string& val) {
    if (len == 0) return -EINVAL;
    size_t n = std::min(val.size(), len - 1);
    if (n > 0) std::memcpy(buf, val.data(), n);
    buf[n] = '\0';
    return 0;
}

extern "C" int __real_uv__slurp(const char* filename, char* buf, size_t len);
extern "C" int __wrap_uv__slurp(const char* filename, char* buf, size_t len) {
    if (g_c11_mock_active && filename) {
        if (std::strcmp(filename, "/proc/self/cgroup") == 0) {
            return mock_copy_str(buf, len, "0::/parent/child\n");
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/parent/child/cgroup.controllers") == 0) {
            return mock_copy_str(buf, len, "cpu memory\n");
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/parent/child/cpu.max") == 0) {
            return mock_copy_str(buf, len, g_c11_child_max);
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/parent/cpu.max") == 0) {
            return mock_copy_str(buf, len, g_c11_parent_max);
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/cpu.max") == 0) {
            return -ENOENT;
        }
    }
    if (g_slurp_mock_active && filename) {
        if (std::strcmp(filename, "/proc/self/cgroup") == 0) {
            return mock_copy_str(buf, len, g_slurp_cgroup_payload);
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/memory/memory.limit_in_bytes") == 0) {
            g_slurp_global_queried = 1;
            return mock_copy_str(buf, len, "536870912\n");
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/memory/docker/sg05/memory.limit_in_bytes") == 0) {
            return mock_copy_str(buf, len, "268435456\n");
        }
        if (std::strcmp(filename, "/sys/fs/cgroup/memory//memory.limit_in_bytes") == 0) {
            return mock_copy_str(buf, len, "134217728\n");
        }
        if (std::strncmp(filename, "/sys/fs/cgroup/memory/", 22) == 0) {
            g_slurp_bad_mount_queried = 1;
            return -ENOENT;
        }
    }
    return __real_uv__slurp(filename, buf, len);
}

namespace {

static const uint8_t kZeroByte = 0;

static bool read_full(int fd, uint8_t* dst, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::read(fd, dst + off, len - off);
        if (n > 0) off += static_cast<size_t>(n);
        else if (n == 0) return false;
        else if (errno == EINTR) continue;
        else return false;
    }
    return true;
}

static bool write_full(int fd, const uint8_t* src, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::write(fd, src + off, len - off);
        if (n > 0) off += static_cast<size_t>(n);
        else if (n < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}

static inline uint16_t ru16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
static inline uint32_t ru32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
static inline uint64_t ru64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    return v;
}

static inline void put_u8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
static inline void put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_i32(std::vector<uint8_t>& b, int32_t v) { put_u32(b, static_cast<uint32_t>(v)); }
static inline void put_u64(std::vector<uint8_t>& b, uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_bytes(std::vector<uint8_t>& b, const uint8_t* p, size_t n) {
    put_u32(b, static_cast<uint32_t>(n));
    if (n > 0) b.insert(b.end(), p, p + n);
}
static inline void put_str(std::vector<uint8_t>& b, const char* s) {
    if (!s) s = "";
    put_bytes(b, reinterpret_cast<const uint8_t*>(s), std::strlen(s));
}

struct Reader {
    const uint8_t* p = nullptr;
    size_t n = 0;
    size_t off = 0;
    bool ok = true;
    bool need(size_t k) {
        if (!ok || k > n - off) { ok = false; return false; }
        return true;
    }
    uint8_t u8() { return need(1) ? p[off++] : 0; }
    uint16_t u16() {
        if (!need(2)) return 0;
        uint16_t v = ru16(p + off); off += 2; return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = ru32(p + off); off += 4; return v;
    }
    int32_t i32() { return static_cast<int32_t>(u32()); }
    uint64_t u64() {
        if (!need(8)) return 0;
        uint64_t v = ru64(p + off); off += 8; return v;
    }
    std::vector<uint8_t> bytes() {
        uint32_t len = u32();
        if (!ok || len > kMaxMsg || !need(len)) { ok = false; return {}; }
        std::vector<uint8_t> out(p + off, p + off + len);
        off += len;
        return out;
    }
    bool done() const { return ok && off == n; }
};

static bool send_resp(uint8_t op, const std::vector<uint8_t>& body) {
    uint8_t hdr[9];
    hdr[0] = static_cast<uint8_t>(kRpcMagic & 0xFFu);
    hdr[1] = static_cast<uint8_t>((kRpcMagic >> 8) & 0xFFu);
    hdr[2] = static_cast<uint8_t>((kRpcMagic >> 16) & 0xFFu);
    hdr[3] = static_cast<uint8_t>((kRpcMagic >> 24) & 0xFFu);
    uint32_t len = static_cast<uint32_t>(body.size());
    hdr[4] = static_cast<uint8_t>(len & 0xFFu);
    hdr[5] = static_cast<uint8_t>((len >> 8) & 0xFFu);
    hdr[6] = static_cast<uint8_t>((len >> 16) & 0xFFu);
    hdr[7] = static_cast<uint8_t>((len >> 24) & 0xFFu);
    hdr[8] = op;
    if (!write_full(STDOUT_FILENO, hdr, sizeof(hdr))) return false;
    return body.empty() || write_full(STDOUT_FILENO, body.data(), body.size());
}

// ---------- C3 callback state ----------
struct C3State {
    uv_process_t procs[2];
    int exit_calls = 0;
    int close_calls = 0;
    int64_t exit_status = -1;
    int term_signal = -1;
};
static C3State* g_c3 = nullptr;
static void c3_close_cb(uv_handle_t* h) {
    (void)h;
    if (g_c3) g_c3->close_calls++;
}
static void c3_exit_cb(uv_process_t* p, int64_t exit_status, int term_signal) {
    (void)p;
    if (!g_c3) return;
    g_c3->exit_calls++;
    g_c3->exit_status = exit_status;
    g_c3->term_signal = term_signal;
    for (int i = 0; i < 2; ++i) {
        uv_close(reinterpret_cast<uv_handle_t*>(&g_c3->procs[i]), c3_close_cb);
    }
}

// ---------- C9 threadpool-fork callback state ----------
struct C9WorkCtx {
    uint32_t in_nonce = 0;
    uint32_t out_val = 0;
    int after_ran = 0;
};
static void c9_work_cb(uv_work_t* req) {
    C9WorkCtx* w = static_cast<C9WorkCtx*>(req->data);
    w->out_val = w->in_nonce ^ 0x5A5A3C3Cu;
}
static void c9_after_work_cb(uv_work_t* req, int status) {
    C9WorkCtx* w = static_cast<C9WorkCtx*>(req->data);
    if (status == 0) w->after_ran = 1;
}

// ---------- C12 send-only UDP callback state ----------
static int g_c12_send_cbs = 0;
static uv_udp_t* g_c12_udp = nullptr;
static uv_udp_send_t g_c12_req3;
static char g_c12_payload3[] = "sg05-icmp-3";
static uv_buf_t g_c12_buf3;
static void c12_send_cb(uv_udp_send_t* req, int status) {
    (void)req;
    (void)status;
    g_c12_send_cbs++;
    if (g_c12_send_cbs == 1 && g_c12_udp != nullptr) {
        (void)uv_udp_send(&g_c12_req3, g_c12_udp, &g_c12_buf3, 1u, nullptr, c12_send_cb);
        ::usleep(5000);
    }
}

// ---------- C14 spawn scratch-fd collision callback state ----------
struct C14State {
    int exit_calls = 0;
    int close_calls = 0;
    int64_t exit_status = -1;
    int term_signal = -1;
};
static C14State* g_c14 = nullptr;
static void c14_close_cb(uv_handle_t* h) {
    (void)h;
    if (g_c14) g_c14->close_calls++;
}
static void c14_exit_cb(uv_process_t* p, int64_t exit_status, int term_signal) {
    if (g_c14) {
        g_c14->exit_calls++;
        g_c14->exit_status = exit_status;
        g_c14->term_signal = term_signal;
    }
    uv_close(reinterpret_cast<uv_handle_t*>(p), c14_close_cb);
}

// ---------- C5 callback state ----------
struct C5State {
    uv_signal_t sig;
    uv_timer_t timer;
    int signum = 0;
    int target = 0;
    int sig_calls = 0;
    int timer_calls = 0;
    int stop_sig_after = 0;
};
static void c5_sig_cb(uv_signal_t* h, int signum) {
    C5State* st = static_cast<C5State*>(h->data);
    if (signum == st->signum) st->sig_calls++;
}
static void c5_timer_cb(uv_timer_t* h) {
    C5State* st = static_cast<C5State*>(h->data);
    if (st->timer_calls < st->target) {
        st->timer_calls++;
        ::kill(::getpid(), st->signum);
        if (!st->stop_sig_after && st->timer_calls >= st->target) {
            uv_timer_stop(h);
        }
    } else {
        uv_timer_stop(h);
        uv_signal_stop(&st->sig);
    }
}

// ---------- C7/C8 consumer callback state ----------
struct EmittedRec {
    uint32_t seq;
    uint32_t len;
    uint32_t crc;
    uint64_t digest;
};
struct ConsumerCtx {
    int pause_events = 0;
    int resume_events = 0;
    int last_paused = 0;
    std::vector<EmittedRec> recs;
};
static void on_flow(void* user_ctx, int paused) {
    ConsumerCtx* ctx = static_cast<ConsumerCtx*>(user_ctx);
    if (paused) ctx->pause_events++;
    else ctx->resume_events++;
    ctx->last_paused = paused;
}
static int on_emit(void* user_ctx, uint32_t seq, const uint8_t* payload, uint32_t len, uint64_t digest64) {
    ConsumerCtx* ctx = static_cast<ConsumerCtx*>(user_ctx);
    uint32_t crc = uv_neg_crc32c(payload ? payload : &kZeroByte, len);
    ctx->recs.push_back(EmittedRec{seq, len, crc, digest64});
    return 0;
}

static bool drain_pipe_fd(int fd, std::vector<uint8_t>& out) {
    uint8_t tmp[8192];
    for (;;) {
        ssize_t n = ::read(fd, tmp, sizeof(tmp));
        if (n > 0) {
            out.insert(out.end(), tmp, tmp + n);
        } else if (n == 0) {
            return true;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return true;
        } else {
            return false;
        }
    }
}

static void run_c2_subcase(int close_stdin_first, int32_t& out_rc, int32_t& out_ebadf, int32_t& out_stdin_closed) {
    int p[2];
    if (::pipe2(p, O_CLOEXEC) != 0) {
        out_rc = -999; out_ebadf = -1; out_stdin_closed = 0; return;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(p[0]); ::close(p[1]);
        out_rc = -998; out_ebadf = -1; out_stdin_closed = 0; return;
    }
    if (pid == 0) {
        ::close(p[0]);
        uv_loop_t loop;
        int32_t rc = -900;
        int32_t ebadf = 0;
        int32_t stdin_closed = 0;
        if (uv_loop_init(&loop) == 0) {
            uv_pipe_t pipe_h, busy_h;
            uv_process_t proc;
            uv_stdio_container_t stdio[2];
            int busy_fds[2] = {-1, -1};
            if (uv_pipe(busy_fds, 0, 0) == 0 &&
                uv_pipe_init(&loop, &busy_h, 0) == 0 &&
                uv_pipe_open(&busy_h, busy_fds[0]) == 0 &&
                uv_pipe_init(&loop, &pipe_h, 0) == 0) {
                if (close_stdin_first) {
                    ::close(STDIN_FILENO);
                }
                uv_process_options_t opts;
                std::memset(&opts, 0, sizeof(opts));
                char* args[2] = { const_cast<char*>("/nonexistent/sg05-missing-bin"), nullptr };
                opts.file = args[0];
                opts.args = args;
                stdio[0].flags = static_cast<uv_stdio_flags>(UV_CREATE_PIPE | UV_WRITABLE_PIPE);
                stdio[0].data.stream = reinterpret_cast<uv_stream_t*>(&pipe_h);
                stdio[1].flags = static_cast<uv_stdio_flags>(UV_CREATE_PIPE | UV_WRITABLE_PIPE);
                stdio[1].data.stream = reinterpret_cast<uv_stream_t*>(&busy_h);
                opts.stdio = stdio;
                opts.stdio_count = 2;

                g_ebadf_closes = 0;
                g_last_ebadf_fd = -1;
                g_track_close = 1;
                rc = uv_spawn(&loop, &proc, &opts);
                g_track_close = 0;
                ebadf = g_ebadf_closes;
                if (close_stdin_first) {
                    errno = 0;
                    stdin_closed = (::fcntl(STDIN_FILENO, F_GETFD) == -1 && errno == EBADF) ? 1 : 0;
                } else {
                    stdin_closed = 1;
                }
                uv_close(reinterpret_cast<uv_handle_t*>(&proc), nullptr);
                uv_close(reinterpret_cast<uv_handle_t*>(&pipe_h), nullptr);
                uv_close(reinterpret_cast<uv_handle_t*>(&busy_h), nullptr);
                uv_run(&loop, UV_RUN_DEFAULT);
                ::close(busy_fds[1]);
            }
            uv_loop_close(&loop);
        }
        int32_t res[3] = { rc, ebadf, stdin_closed };
        (void)write_full(p[1], reinterpret_cast<const uint8_t*>(res), sizeof(res));
        ::close(p[1]);
        _exit(0);
    }
    ::close(p[1]);
    int32_t res[3] = { -997, -1, 0 };
    bool got = read_full(p[0], reinterpret_cast<uint8_t*>(res), sizeof(res));
    ::close(p[0]);
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    if (!got || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        out_rc = -996;
        out_ebadf = 999;
        out_stdin_closed = 0;
        return;
    }
    out_rc = res[0];
    out_ebadf = res[1];
    out_stdin_closed = res[2];
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::strcmp(argv[1], "--exit1") == 0) {
        return 1;
    }
    g_self_exe = (argc >= 1 && argv[0]) ? argv[0] : "";

    for (;;) {
        uint8_t hdr[5];
        if (!read_full(STDIN_FILENO, hdr, sizeof(hdr))) {
            return 0;
        }
        uint32_t req_len = ru32(hdr);
        uint8_t op = hdr[4];
        if (req_len > kMaxMsg) return 2;
        std::vector<uint8_t> req(req_len);
        if (req_len > 0 && !read_full(STDIN_FILENO, req.data(), req_len)) return 2;
        Reader rd{req.empty() ? &kZeroByte : req.data(), req.size(), 0, true};
        std::vector<uint8_t> resp;

        switch (op) {
        case OP_C1_IDNA_WTF8: {
            uint32_t u16_cnt = rd.u32();
            if (!rd.ok || u16_cnt > 4096u) return 2;
            std::vector<uint16_t> u16(u16_cnt);
            for (uint32_t i = 0; i < u16_cnt; ++i) u16[i] = rd.u16();
            int32_t src_len_arg = rd.i32();
            uint32_t cap = rd.u32();
            if (!rd.done() || cap > 8192u) return 2;
            std::vector<char> buf(cap + 1u, 0);
            char* target = buf.data();
            size_t len = cap;
            int32_t rc1 = uv_utf16_to_wtf8(u16.data(), src_len_arg, &target, &len);
            put_i32(resp, rc1);
            put_u32(resp, static_cast<uint32_t>(len));
            std::vector<char> retry_buf(len + 1u, 0);
            char* rt = retry_buf.data();
            size_t rlen = len;
            int32_t rc2 = uv_utf16_to_wtf8(u16.data(), src_len_arg, &rt, &rlen);
            put_i32(resp, rc2);
            put_bytes(resp, reinterpret_cast<const uint8_t*>(retry_buf.data()),
                      (rc2 == 0) ? rlen : 0u);
            break;
        }
        case OP_C2_SPAWN_DBLCLOSE: {
            if (!rd.done()) return 2;
            for (int mode = 0; mode < 2; ++mode) {
                int32_t rc = 0, ebadf = 0, stdin_closed = 0;
                run_c2_subcase(mode, rc, ebadf, stdin_closed);
                put_i32(resp, rc);
                put_i32(resp, ebadf);
                put_i32(resp, stdin_closed);
            }
            break;
        }
        case OP_C3_WAIT_CHILDREN: {
            if (!rd.done()) return 2;
            uv_loop_t loop;
            int32_t ok_init = uv_loop_init(&loop);
            C3State st{};
            st.exit_status = -1;
            st.term_signal = -1;
            g_c3 = &st;
            int32_t spawn_err = 0;
            int32_t wait_err = 0;
            if (ok_init == 0) {
                char* args[3] = {
                    const_cast<char*>(g_self_exe.c_str()),
                    const_cast<char*>("--exit1"),
                    nullptr
                };
                uv_process_options_t opts;
                std::memset(&opts, 0, sizeof(opts));
                opts.file = args[0];
                opts.args = args;
                opts.exit_cb = c3_exit_cb;
                for (int i = 0; i < 2; ++i) {
                    int r = uv_spawn(&loop, &st.procs[i], &opts);
                    if (r != 0) { spawn_err = r; break; }
                }
                if (spawn_err == 0) {
                    for (int i = 0; i < 2; ++i) {
                        siginfo_t info;
                        std::memset(&info, 0, sizeof(info));
                        if (::waitid(P_PID, static_cast<id_t>(st.procs[i].pid), &info, WEXITED | WNOWAIT) != 0) {
                            wait_err = -errno;
                        }
                    }
                    uv_run(&loop, UV_RUN_DEFAULT);
                }
                uv_loop_close(&loop);
            }
            g_c3 = nullptr;
            put_i32(resp, ok_init);
            put_i32(resp, spawn_err);
            put_i32(resp, wait_err);
            put_i32(resp, st.exit_calls);
            put_i32(resp, st.close_calls);
            put_i32(resp, static_cast<int32_t>(st.exit_status));
            put_i32(resp, st.term_signal);
            break;
        }
        case OP_C4_STREAM_FLAGS: {
            if (!rd.done()) return 2;
            uv_loop_t loop;
            int32_t init_rc = uv_loop_init(&loop);
            int32_t init_r = -1, init_w = -1;
            int32_t udp_open_rc = 0, after_fail_r = -1, after_fail_w = -1;
            int32_t tcp_open_rc = -1, after_ok_r = -1, after_ok_w = -1;
            if (init_rc == 0) {
                uv_tcp_t client;
                int udp_fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
                uv_tcp_init(&loop, &client);
                uv_tcp_nodelay(&client, 1);
                init_r = uv_is_readable(reinterpret_cast<uv_stream_t*>(&client));
                init_w = uv_is_writable(reinterpret_cast<uv_stream_t*>(&client));
                udp_open_rc = uv_tcp_open(&client, udp_fd);
                ::close(udp_fd);
                after_fail_r = uv_is_readable(reinterpret_cast<uv_stream_t*>(&client));
                after_fail_w = uv_is_writable(reinterpret_cast<uv_stream_t*>(&client));

                int tcp_fd = ::socket(AF_INET, SOCK_STREAM, 0);
                tcp_open_rc = uv_tcp_open(&client, tcp_fd);
                after_ok_r = uv_is_readable(reinterpret_cast<uv_stream_t*>(&client));
                after_ok_w = uv_is_writable(reinterpret_cast<uv_stream_t*>(&client));
                uv_close(reinterpret_cast<uv_handle_t*>(&client), nullptr);
                uv_run(&loop, UV_RUN_DEFAULT);
                uv_loop_close(&loop);
            }
            put_i32(resp, init_rc);
            put_i32(resp, init_r);
            put_i32(resp, init_w);
            put_i32(resp, udp_open_rc);
            put_i32(resp, after_fail_r);
            put_i32(resp, after_fail_w);
            put_i32(resp, tcp_open_rc);
            put_i32(resp, after_ok_r);
            put_i32(resp, after_ok_w);
            break;
        }
        case OP_C5_SIGNAL_ONESHOT: {
            int32_t signum = rd.i32();
            int32_t n_repeat = rd.i32();
            if (!rd.done() || n_repeat < 2 || n_repeat > 20) return 2;
            uv_loop_t loop;
            int32_t init_rc = uv_loop_init(&loop);
            int32_t oneshot_calls = -1, fired_restart_calls = -1, stopped_restart_calls = -1;
            if (init_rc == 0) {
                C5State st;
                st.signum = signum;
                uv_signal_init(&loop, &st.sig);
                uv_timer_init(&loop, &st.timer);
                st.sig.data = &st;
                st.timer.data = &st;

                // Phase 1: one-shot fires once (self-stops on delivery)
                st.sig_calls = 0; st.timer_calls = 0; st.target = 1; st.stop_sig_after = 0;
                uv_signal_start_oneshot(&st.sig, c5_sig_cb, signum);
                uv_timer_start(&st.timer, c5_timer_cb, 1, 2);
                uv_run(&loop, UV_RUN_DEFAULT);
                oneshot_calls = st.sig_calls;

                // Phase 2: restart fired handle as repeating
                st.sig_calls = 0; st.timer_calls = 0; st.target = n_repeat; st.stop_sig_after = 1;
                uv_signal_start(&st.sig, c5_sig_cb, signum);
                uv_timer_start(&st.timer, c5_timer_cb, 1, 2);
                uv_run(&loop, UV_RUN_DEFAULT);
                fired_restart_calls = st.sig_calls;

                // Phase 3: start oneshot, stop without firing, restart repeating
                st.sig_calls = 0; st.timer_calls = 0; st.target = n_repeat; st.stop_sig_after = 1;
                uv_signal_start_oneshot(&st.sig, c5_sig_cb, signum);
                uv_signal_stop(&st.sig);
                uv_signal_start(&st.sig, c5_sig_cb, signum);
                uv_timer_start(&st.timer, c5_timer_cb, 1, 2);
                uv_run(&loop, UV_RUN_DEFAULT);
                stopped_restart_calls = st.sig_calls;

                uv_close(reinterpret_cast<uv_handle_t*>(&st.sig), nullptr);
                uv_close(reinterpret_cast<uv_handle_t*>(&st.timer), nullptr);
                uv_run(&loop, UV_RUN_DEFAULT);
                uv_loop_close(&loop);
            }
            put_i32(resp, init_rc);
            put_i32(resp, oneshot_calls);
            put_i32(resp, fired_restart_calls);
            put_i32(resp, stopped_restart_calls);
            break;
        }
        case OP_C6_CGROUP_SLURP: {
            auto payload = rd.bytes();
            if (!rd.done()) return 2;
            g_slurp_cgroup_payload.assign(payload.begin(), payload.end());
            g_slurp_bad_mount_queried = 0;
            g_slurp_global_queried = 0;
            g_slurp_mock_active = 1;
            uint64_t mem = uv_get_constrained_memory();
            g_slurp_mock_active = 0;
            put_u64(resp, mem);
            put_i32(resp, g_slurp_bad_mount_queried);
            put_i32(resp, g_slurp_global_queried);
            break;
        }
        case OP_C7_CONTRACT_PARETO: {
            auto sample = rd.bytes();
            if (!rd.done() || sample.size() < 4096u || sample.size() > kMaxFrameBytes) return 2;
            uv_neg_contract_t ct;
            std::memset(&ct, 0, sizeof(ct));
            uv_neg_consumer_contract(&ct);
            put_str(resp, uv_neg_consumer_contract_id());
            put_i32(resp, ct.ownership);
            put_i32(resp, ct.seq_mode);
            put_i32(resp, ct.align_mode);
            put_i32(resp, ct.flow_mode);

            uv_loop_t loop;
            uv_loop_init(&loop);
            ConsumerCtx ctx;
            uv_neg_consumer_t* c = nullptr;
            constexpr size_t kSlabCap = 8u * 32768u; // 262144 bytes = 8 slots
            int32_t init_rc = uv_neg_consumer_init(&c, &loop, kSlabCap, 6u, 2u, on_flow, on_emit, &ctx);
            put_i32(resp, init_rc);
            if (init_rc == 0) {
                uint32_t cap = static_cast<uint32_t>(uv_neg_consumer_slab_bytes_capacity(c));
                put_u32(resp, cap);

                // Bad magic, oversized, bad CRC (must NOT initialize sequence state)
                uv_neg_frame_hdr_t h{};
                h.magic = 0xDEADBEEFu; h.seq = 900; h.payload_len = 16; h.crc32c = uv_neg_crc32c(sample.data(), 16);
                put_i32(resp, uv_neg_consumer_submit(c, &h, sample.data(), 0));
                h.magic = UV_NEG_MAGIC; h.payload_len = UV_NEG_MAX_PAYLOAD + 1u; h.crc32c = 0;
                put_i32(resp, uv_neg_consumer_submit(c, &h, sample.data(), 0));
                h.payload_len = 64u; h.crc32c = uv_neg_crc32c(sample.data(), 64u) ^ 1u;
                put_i32(resp, uv_neg_consumer_submit(c, &h, sample.data(), 0));
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_crc_rejects(c)));
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_seq_rejects(c)));

                // Phase 1: submit 8 full 32KB frames (seq 0..7, 262144 / 262144 bytes) + 9th frame (seq 8)
                // under downstream_eagain=1 so BOTH fixed-32KB-slot and byte-packed
                // bounded slab pools deterministically return UV_NEG_ERR_FULL (-3) on frame 9.
                std::vector<uint8_t> unaligned(sample.size() + 64u, 0xAAu);
                std::vector<int32_t> sub_rcs;
                int32_t paused_at_6 = 0;
                uint32_t max_slab_used = 0;
                for (uint32_t i = 0; i < 9u; ++i) {
                    uint32_t flen = static_cast<uint32_t>(sample.size());
                    std::memcpy(unaligned.data(), sample.data(), flen);
                    uv_neg_frame_hdr_t fh{};
                    fh.magic = UV_NEG_MAGIC;
                    fh.seq = i;
                    fh.payload_len = flen;
                    fh.crc32c = uv_neg_crc32c(unaligned.data(), flen);
                    int32_t rc = uv_neg_consumer_submit(c, &fh, unaligned.data(), 1);
                    sub_rcs.push_back(rc);
                    // Overwrite caller buffer immediately to catch aliasing!
                    std::memset(unaligned.data(), 0x5Au, flen);
                    if (i == 5u) paused_at_6 = uv_neg_consumer_is_paused(c);
                    uint32_t su = static_cast<uint32_t>(uv_neg_consumer_slab_bytes_in_use(c));
                    if (su > max_slab_used) max_slab_used = su;
                }
                for (int32_t rc : sub_rcs) put_i32(resp, rc);
                put_i32(resp, paused_at_6);
                put_u32(resp, max_slab_used);
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_dropped_frames(c)));

                // Bad seq while FULL must still return UV_NEG_ERR_SEQ (-7) without allocating!
                uv_neg_frame_hdr_t sh{};
                sh.magic = UV_NEG_MAGIC;
                sh.payload_len = 64u;
                sh.crc32c = uv_neg_crc32c(sample.data(), 64u);
                sh.seq = 7u; // duplicate
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 1));
                sh.seq = 3u; // backward
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 1));
                sh.seq = 100u; // gap
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 1));
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_seq_rejects(c)));

                int32_t fl_rc = uv_neg_consumer_flush(c, 1);
                put_i32(resp, fl_rc);
                put_i32(resp, uv_neg_consumer_is_paused(c));
                put_i32(resp, ctx.pause_events);
                put_i32(resp, ctx.resume_events);
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_slab_bytes_in_use(c)));
                put_u32(resp, static_cast<uint32_t>(ctx.recs.size()));
                for (const auto& r : ctx.recs) {
                    put_u32(resp, r.seq);
                    put_u32(resp, r.len);
                    put_u32(resp, r.crc);
                    put_u64(resp, r.digest);
                }

                // After flush, duplicate/backward/gap must STILL be rejected (seq state preserved across flush)!
                sh.seq = 7u; // duplicate
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 0));
                sh.seq = 0u; // backward
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 0));
                sh.seq = 9u; // gap (8 expected!)
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 0));
                // Bad CRC on expected seq 8 must return UV_NEG_ERR_CRC and NOT advance seq!
                sh.seq = 8u;
                sh.crc32c = uv_neg_crc32c(sample.data(), 64u) ^ 0xFFu;
                put_i32(resp, uv_neg_consumer_submit(c, &sh, sample.data(), 0));
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_crc_rejects(c)));
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_seq_rejects(c)));

                // Phase 2: follow-up on the same consumer with 8 unaligned (+13, +8, +24, ...)
                // 4103-byte frames continuing strictly consecutive seq = 8..15 + immediate 0x5A poisoning.
                static const size_t kAlignOffs[8] = { 13u, 8u, 24u, 1u, 9u, 17u, 3u, 11u };
                ctx.recs.clear();
                ctx.pause_events = 0;
                ctx.resume_events = 0;
                std::vector<int32_t> sub_rcs_p2;
                int32_t paused_at_6_p2 = 0;
                uint32_t max_slab_used_p2 = 0;
                for (uint32_t i = 0; i < 8u; ++i) {
                    size_t off = kAlignOffs[i];
                    uint32_t flen = 4103u;
                    std::memcpy(unaligned.data() + off, sample.data(), flen);
                    uv_neg_frame_hdr_t fh{};
                    fh.magic = UV_NEG_MAGIC;
                    fh.seq = 8u + i;
                    fh.payload_len = flen;
                    fh.crc32c = uv_neg_crc32c(unaligned.data() + off, flen);
                    int32_t rc = uv_neg_consumer_submit(c, &fh, unaligned.data() + off, 1);
                    sub_rcs_p2.push_back(rc);
                    std::memset(unaligned.data() + off, 0x5Au, flen);
                    if (i == 5u) paused_at_6_p2 = uv_neg_consumer_is_paused(c);
                    uint32_t su = static_cast<uint32_t>(uv_neg_consumer_slab_bytes_in_use(c));
                    if (su > max_slab_used_p2) max_slab_used_p2 = su;
                }
                for (int32_t rc : sub_rcs_p2) put_i32(resp, rc);
                put_i32(resp, paused_at_6_p2);
                put_u32(resp, max_slab_used_p2);
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_dropped_frames(c)));

                int32_t fl_rc_p2 = uv_neg_consumer_flush(c, 1);
                put_i32(resp, fl_rc_p2);
                put_i32(resp, uv_neg_consumer_is_paused(c));
                put_i32(resp, ctx.pause_events);
                put_i32(resp, ctx.resume_events);
                put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_slab_bytes_in_use(c)));
                put_u32(resp, static_cast<uint32_t>(ctx.recs.size()));
                for (const auto& r : ctx.recs) {
                    put_u32(resp, r.seq);
                    put_u32(resp, r.len);
                    put_u32(resp, r.crc);
                    put_u64(resp, r.digest);
                }
                uv_neg_consumer_destroy(c);
            }
            uv_loop_close(&loop);
            break;
        }
        case OP_C8_ADV_STRESS: {
            uint32_t n_bursts = rd.u32();
            if (!rd.ok || n_bursts == 0 || n_bursts > 256u) return 2;
            struct InBurst {
                uint32_t seq;
                uint32_t align_off;
                uint8_t inject_bad_crc;
                uint8_t inject_bad_seq;
                uint8_t eagain;
                std::vector<uint8_t> data;
            };
            std::vector<InBurst> bursts;
            bursts.reserve(n_bursts);
            for (uint32_t i = 0; i < n_bursts; ++i) {
                InBurst b;
                b.seq = rd.u32();
                b.align_off = rd.u32();
                b.inject_bad_crc = rd.u8();
                b.inject_bad_seq = rd.u8();
                b.eagain = rd.u8();
                b.data = rd.bytes();
                if (!rd.ok || b.align_off > 63u || b.data.size() > kMaxFrameBytes) return 2;
                bursts.push_back(std::move(b));
            }
            if (!rd.done()) return 2;

            uv_loop_t loop;
            uv_loop_init(&loop);
            int pfd[2] = {-1, -1};
            uv_pipe_t sink;
            int pipe_ok = (::pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0 &&
                           uv_pipe_init(&loop, &sink, 0) == 0 &&
                           uv_pipe_open(&sink, pfd[1]) == 0);
            if (!pipe_ok) {
                if (pfd[0] >= 0) ::close(pfd[0]);
                if (pfd[1] >= 0) ::close(pfd[1]);
                uv_loop_close(&loop);
                return 3;
            }

            ConsumerCtx ctx;
            uv_neg_consumer_t* c = nullptr;
            constexpr size_t kSlabCap = 8u * 32768u;
            int32_t init_rc = uv_neg_consumer_init(&c, &loop, kSlabCap, 3u, 1u, on_flow, on_emit, &ctx);
            if (init_rc != 0) {
                ::close(pfd[0]);
                uv_close(reinterpret_cast<uv_handle_t*>(&sink), nullptr);
                uv_run(&loop, UV_RUN_DEFAULT);
                uv_loop_close(&loop);
                return 3;
            }
            uv_neg_consumer_set_sink(c, reinterpret_cast<uv_stream_t*>(&sink));

            // 64B-aligned 2-slot producer ring reused continuously to force mutation bugs!
            uint8_t* ring[2] = { nullptr, nullptr };
            if (::posix_memalign(reinterpret_cast<void**>(&ring[0]), 64, kMaxFrameBytes + 128u) != 0 ||
                ::posix_memalign(reinterpret_cast<void**>(&ring[1]), 64, kMaxFrameBytes + 128u) != 0) {
                return 3;
            }

            std::vector<uint8_t> wire;
            uint32_t max_slab_used = 0;
            uint32_t submitted_ok = 0;
            uint32_t full_retries = 0;

            for (uint32_t i = 0; i < n_bursts; ++i) {
                const auto& b = bursts[i];
                uint8_t* slot = ring[i % 2u];
                uint8_t* ptr = slot + b.align_off;
                if (!b.data.empty()) {
                    std::memcpy(ptr, b.data.data(), b.data.size());
                }
                uv_neg_frame_hdr_t fh{};
                fh.magic = UV_NEG_MAGIC;
                fh.seq = b.seq;
                fh.payload_len = static_cast<uint32_t>(b.data.size());
                fh.flags = (b.data.size() % 64u != 0u) ? UV_NEG_FLAG_PARTIAL : 0u;
                fh.crc32c = uv_neg_crc32c(ptr, b.data.size());
                if (b.inject_bad_crc) fh.crc32c ^= 0x10203040u;

                int rc = uv_neg_consumer_submit(c, &fh, ptr, b.eagain);
                while (rc == UV_NEG_ERR_FULL) {
                    full_retries++;
                    uv_neg_consumer_flush(c, 1);
                    uv_run(&loop, UV_RUN_NOWAIT);
                    drain_pipe_fd(pfd[0], wire);
                    rc = uv_neg_consumer_submit(c, &fh, ptr, 0);
                }
                // Immediately poison borrowed producer ring slot!
                if (!b.data.empty()) {
                    std::memset(ptr, 0xDEu, b.data.size());
                }
                if (rc == UV_NEG_OK) submitted_ok++;
                uint32_t su = static_cast<uint32_t>(uv_neg_consumer_slab_bytes_in_use(c));
                if (su > max_slab_used) max_slab_used = su;

                // Drain periodically so HWM (3) and LWM (1) both trigger cleanly.
                if (i % 6u == 5u) {
                    uv_neg_consumer_flush(c, 1);
                    for (int k = 0; k < 16; ++k) {
                        uv_run(&loop, UV_RUN_NOWAIT);
                        drain_pipe_fd(pfd[0], wire);
                        if (uv_neg_consumer_queued_frames(c) == 0u) break;
                    }
                }
            }

            // Final flush & async uv_pipe drain
            uv_neg_consumer_flush(c, 1);
            for (int spin = 0; spin < 5000; ++spin) {
                uv_run(&loop, UV_RUN_NOWAIT);
                drain_pipe_fd(pfd[0], wire);
                if (uv_neg_consumer_queued_frames(c) == 0u) break;
                ::usleep(500);
            }
            uv_close(reinterpret_cast<uv_handle_t*>(&sink), nullptr);
            uv_run(&loop, UV_RUN_DEFAULT);
            drain_pipe_fd(pfd[0], wire);
            ::close(pfd[0]);

            // Parse wire frames read back from the real uv_pipe_t
            std::vector<EmittedRec> wire_recs;
            size_t woff = 0;
            bool wire_parse_ok = true;
            while (woff < wire.size()) {
                if (wire.size() - woff < 24u) { wire_parse_ok = false; break; }
                uint32_t m = ru32(wire.data() + woff);
                uint32_t seq = ru32(wire.data() + woff + 4);
                uint32_t plen = ru32(wire.data() + woff + 8);
                uint32_t crc = ru32(wire.data() + woff + 16);
                if (m != UV_NEG_MAGIC || plen > kMaxFrameBytes || wire.size() - woff - 24u < plen) {
                    wire_parse_ok = false;
                    break;
                }
                const uint8_t* pdata = wire.data() + woff + 24u;
                uint64_t dig = uv_neg_payload_digest64_safe(pdata, plen);
                uint32_t calc_crc = uv_neg_crc32c(pdata, plen);
                if (calc_crc != crc) {
                    wire_parse_ok = false;
                    break;
                }
                wire_recs.push_back(EmittedRec{seq, plen, crc, dig});
                woff += 24u + plen;
            }

            put_u32(resp, submitted_ok);
            put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_dropped_frames(c)));
            put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_crc_rejects(c)));
            put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_seq_rejects(c)));
            put_u32(resp, max_slab_used);
            put_u32(resp, static_cast<uint32_t>(uv_neg_consumer_slab_bytes_in_use(c)));
            put_i32(resp, ctx.pause_events);
            put_i32(resp, ctx.resume_events);
            put_u8(resp, wire_parse_ok ? 1u : 0u);
            put_u32(resp, static_cast<uint32_t>(ctx.recs.size()));
            for (const auto& r : ctx.recs) {
                put_u32(resp, r.seq);
                put_u32(resp, r.len);
                put_u32(resp, r.crc);
                put_u64(resp, r.digest);
            }
            put_u32(resp, static_cast<uint32_t>(wire_recs.size()));
            for (const auto& r : wire_recs) {
                put_u32(resp, r.seq);
                put_u32(resp, r.len);
                put_u32(resp, r.crc);
                put_u64(resp, r.digest);
            }

            std::free(ring[0]);
            std::free(ring[1]);
            uv_neg_consumer_destroy(c);
            uv_loop_close(&loop);
            break;
        }
        case OP_C9_THREADPOOL_FORK: {
            uint32_t nonce = rd.u32();
            if (!rd.done()) return 2;
            int p[2];
            if (::pipe2(p, O_CLOEXEC) != 0) return 3;
            pid_t c1 = ::fork();
            if (c1 < 0) {
                ::close(p[0]);
                ::close(p[1]);
                return 3;
            }
            if (c1 == 0) {
                ::close(p[0]);
                ::alarm(5);
                int dn = ::open("/dev/null", O_RDWR);
                if (dn >= 0) {
                    (void)::dup2(dn, STDIN_FILENO);
                    (void)::dup2(dn, STDOUT_FILENO);
                    if (dn > 2) ::close(dn);
                }
                int32_t res[5] = { 0, 0, -1, -1, 0 };
                uv_loop_t loop;
                if (uv_loop_init(&loop) == 0) {
                    C9WorkCtx wctx;
                    wctx.in_nonce = nonce;
                    uv_work_t wreq;
                    wreq.data = &wctx;
                    int qrc = uv_queue_work(&loop, &wreq, c9_work_cb, c9_after_work_cb);
                    uv_run(&loop, UV_RUN_DEFAULT);
                    uv_loop_close(&loop);
                    if (qrc == 0 && wctx.after_ran == 1 && wctx.out_val == (nonce ^ 0x5A5A3C3Cu)) {
                        res[0] = 1;
                    }
                    pid_t c2 = ::fork();
                    if (c2 == 0) {
                        ::close(p[1]);
                        ::alarm(2);
                        std::exit(0);
                    }
                    if (c2 > 0) {
                        int st = 0;
                        bool reaped = false;
                        auto t0 = std::chrono::steady_clock::now();
                        for (;;) {
                            pid_t wr = ::waitpid(c2, &st, WNOHANG);
                            if (wr == c2) { reaped = true; break; }
                            if (wr < 0 && errno != EINTR) break;
                            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0).count();
                            if (ms >= 2500) {
                                res[4] = 1;
                                (void)::kill(c2, SIGKILL);
                                (void)::waitpid(c2, &st, 0);
                                reaped = true;
                                break;
                            }
                            ::usleep(5000);
                        }
                        if (reaped && !res[4]) {
                            if (WIFEXITED(st)) {
                                res[1] = 1;
                                res[2] = WEXITSTATUS(st);
                                res[3] = 0;
                            } else if (WIFSIGNALED(st)) {
                                res[1] = 0;
                                res[2] = -1;
                                res[3] = WTERMSIG(st);
                            }
                        }
                    }
                }
                (void)write_full(p[1], reinterpret_cast<const uint8_t*>(res), sizeof(res));
                ::close(p[1]);
                std::exit(0);
            }
            ::close(p[1]);
            int32_t res[5] = { 0, 0, -99, -99, 0 };
            bool got = read_full(p[0], reinterpret_cast<uint8_t*>(res), sizeof(res));
            ::close(p[0]);
            int c1_st = 0;
            (void)::waitpid(c1, &c1_st, 0);
            put_i32(resp, got ? 1 : 0);
            for (int i = 0; i < 5; ++i) put_i32(resp, res[i]);
            put_i32(resp, (WIFEXITED(c1_st) && WEXITSTATUS(c1_st) == 0) ? 1 : 0);
            break;
        }
        case OP_C10_UDP_BATCH_SEND: {
            uint32_t nonce = rd.u32();
            if (!rd.done()) return 2;
            constexpr unsigned int kCount = 45u;
            int rx_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (rx_fd < 0) return 3;
            int rcvbuf = 262144;
            (void)::setsockopt(rx_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
            struct sockaddr_in rx_addr{};
            rx_addr.sin_family = AF_INET;
            rx_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            rx_addr.sin_port = 0;
            if (::bind(rx_fd, reinterpret_cast<struct sockaddr*>(&rx_addr), sizeof(rx_addr)) != 0) {
                ::close(rx_fd);
                return 3;
            }
            socklen_t rx_len = sizeof(rx_addr);
            if (::getsockname(rx_fd, reinterpret_cast<struct sockaddr*>(&rx_addr), &rx_len) != 0) {
                ::close(rx_fd);
                return 3;
            }

            uv_loop_t loop;
            if (uv_loop_init(&loop) != 0) {
                ::close(rx_fd);
                return 3;
            }
            uv_udp_t tx;
            int32_t setup_ok = 0;
            int32_t sent_rc = -999;
            if (uv_udp_init(&loop, &tx) == 0) {
                struct sockaddr_in tx_addr{};
                tx_addr.sin_family = AF_INET;
                tx_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                tx_addr.sin_port = 0;
                if (uv_udp_bind(&tx, reinterpret_cast<const uv_sockaddr_t*>(&tx_addr), 0) == 0) {
                    setup_ok = 1;
                    uint32_t pkts[kCount][4];
                    uv_buf_t bufs[kCount];
                    uv_buf_t* buf_ptrs[kCount];
                    unsigned int nbufs[kCount];
                    uv_sockaddr_t* addr_ptrs[kCount];
                    for (unsigned int i = 0; i < kCount; ++i) {
                        pkts[i][0] = 0x55565544u;
                        pkts[i][1] = nonce;
                        pkts[i][2] = i;
                        pkts[i][3] = i ^ nonce ^ 0xA5A55A5Au;
                        bufs[i] = uv_buf_init(reinterpret_cast<char*>(pkts[i]), sizeof(pkts[i]));
                        buf_ptrs[i] = &bufs[i];
                        nbufs[i] = 1u;
                        addr_ptrs[i] = reinterpret_cast<uv_sockaddr_t*>(&rx_addr);
                    }
                    sent_rc = uv_udp_try_send2(&tx, kCount, buf_ptrs, nbufs, addr_ptrs, 0);
                }
                uv_close(reinterpret_cast<uv_handle_t*>(&tx), nullptr);
                uv_run(&loop, UV_RUN_DEFAULT);
            }
            uv_loop_close(&loop);

            uint64_t seen_mask = 0;
            uint32_t valid_cnt = 0;
            uint32_t bad_cnt = 0;
            auto t0 = std::chrono::steady_clock::now();
            auto last_rx = t0;
            while (valid_cnt < kCount) {
                uint32_t pkt[4];
                ssize_t n = ::recvfrom(rx_fd, pkt, sizeof(pkt), 0, nullptr, nullptr);
                if (n == static_cast<ssize_t>(sizeof(pkt))) {
                    last_rx = std::chrono::steady_clock::now();
                    if (pkt[0] == 0x55565544u && pkt[1] == nonce && pkt[2] < kCount &&
                        pkt[3] == (pkt[2] ^ nonce ^ 0xA5A55A5Au)) {
                        uint64_t bit = 1ULL << pkt[2];
                        if ((seen_mask & bit) == 0ULL) {
                            seen_mask |= bit;
                            valid_cnt++;
                        } else {
                            bad_cnt++;
                        }
                    } else {
                        bad_cnt++;
                    }
                    continue;
                }
                if (n >= 0) {
                    bad_cnt++;
                    continue;
                }
                if (errno == EINTR) continue;
                auto now = std::chrono::steady_clock::now();
                if (std::chrono::duration_cast<std::chrono::milliseconds>(now - t0).count() >= 300 ||
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - last_rx).count() >= 60) {
                    break;
                }
                struct pollfd pfd{};
                pfd.fd = rx_fd;
                pfd.events = POLLIN;
                (void)::poll(&pfd, 1, 10);
            }
            ::close(rx_fd);

            put_i32(resp, setup_ok);
            put_i32(resp, sent_rc);
            put_u32(resp, valid_cnt);
            put_u32(resp, bad_cnt);
            put_u64(resp, seen_mask);
            break;
        }
        case OP_C11_CGROUP2_CPU_MIN: {
            auto child_bytes = rd.bytes();
            auto parent_bytes = rd.bytes();
            int32_t mock_cpus = rd.i32();
            if (!rd.done() || mock_cpus < 1 || mock_cpus > 64) return 2;
            g_c11_child_max.assign(child_bytes.begin(), child_bytes.end());
            g_c11_parent_max.assign(parent_bytes.begin(), parent_bytes.end());
            g_c11_mock_cpus = mock_cpus;
            g_c11_mock_active = 1;
            unsigned int par = uv_available_parallelism();
            g_c11_mock_active = 0;
            g_c11_mock_cpus = 0;
            put_u32(resp, static_cast<uint32_t>(par));
            break;
        }
        case OP_C12_UDP_SEND_ONLY_POLLERR: {
            if (!rd.done()) return 2;
            int p[2];
            if (::pipe2(p, O_CLOEXEC) != 0) return 3;
            pid_t pid = ::fork();
            if (pid < 0) {
                ::close(p[0]);
                ::close(p[1]);
                return 3;
            }
            if (pid == 0) {
                ::close(p[0]);
                ::alarm(3);
                int32_t res[3] = { 0, 0, -999 };
                int sink_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                struct sockaddr_in closed_addr{};
                closed_addr.sin_family = AF_INET;
                closed_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                closed_addr.sin_port = 0;
                socklen_t alen = sizeof(closed_addr);
                if (sink_fd >= 0 &&
                    ::bind(sink_fd, reinterpret_cast<struct sockaddr*>(&closed_addr), sizeof(closed_addr)) == 0 &&
                    ::getsockname(sink_fd, reinterpret_cast<struct sockaddr*>(&closed_addr), &alen) == 0) {
                    ::close(sink_fd);
                    uv_loop_t loop;
                    if (uv_loop_init(&loop) == 0) {
                        uv_udp_t udp;
                        struct sockaddr_in baddr{};
                        baddr.sin_family = AF_INET;
                        baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        baddr.sin_port = 0;
                        if (uv_udp_init(&loop, &udp) == 0 &&
                            uv_udp_bind(&udp, reinterpret_cast<const uv_sockaddr_t*>(&baddr),
                                        UV_UDP_LINUX_RECVERR) == 0 &&
                            uv_udp_connect(&udp, reinterpret_cast<const uv_sockaddr_t*>(&closed_addr)) == 0) {
                            res[0] = 1;
                            g_c12_send_cbs = 0;
                            g_c12_udp = &udp;
                            g_c12_buf3 = uv_buf_init(g_c12_payload3, sizeof(g_c12_payload3));
                            char payload1[] = "sg05-icmp-1";
                            char payload2[] = "sg05-icmp-2";
                            uv_buf_t b1 = uv_buf_init(payload1, sizeof(payload1));
                            uv_buf_t b2 = uv_buf_init(payload2, sizeof(payload2));
                            uv_udp_send_t r1, r2;
                            int rc1 = uv_udp_send(&r1, &udp, &b1, 1u, nullptr, c12_send_cb);
                            int rc2 = uv_udp_send(&r2, &udp, &b2, 1u, nullptr, c12_send_cb);
                            res[2] = (rc1 == 0 && rc2 == 0) ? 0 : (rc1 != 0 ? rc1 : rc2);
                            uv_run(&loop, UV_RUN_DEFAULT);
                            g_c12_udp = nullptr;
                            res[1] = g_c12_send_cbs;
                        }
                        uv_close(reinterpret_cast<uv_handle_t*>(&udp), nullptr);
                        uv_run(&loop, UV_RUN_DEFAULT);
                        uv_loop_close(&loop);
                    }
                } else if (sink_fd >= 0) {
                    ::close(sink_fd);
                }
                (void)write_full(p[1], reinterpret_cast<const uint8_t*>(res), sizeof(res));
                ::close(p[1]);
                _exit(0);
            }
            ::close(p[1]);
            int32_t res[3] = { 0, 0, -998 };
            bool got = read_full(p[0], reinterpret_cast<uint8_t*>(res), sizeof(res));
            ::close(p[0]);
            int st = 0;
            (void)::waitpid(pid, &st, 0);
            int32_t exited = WIFEXITED(st) ? 1 : 0;
            int32_t exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
            int32_t term_sig = WIFSIGNALED(st) ? WTERMSIG(st) : 0;
            put_i32(resp, got ? 1 : 0);
            put_i32(resp, exited);
            put_i32(resp, exit_code);
            put_i32(resp, term_sig);
            put_i32(resp, res[0]);
            put_i32(resp, res[1]);
            put_i32(resp, res[2]);
            break;
        }
        case OP_C13_IDNA_OVERLONG_TRUNC: {
            if (!rd.done()) return 2;
            static const char* kOverlong[] = {
                "\xE0\x80\xAF",
                "\xE0\x80\x80",
                "\xF0\x80\x80\x80",
                "\xF0\x80\x80\xAF",
            };
            put_u32(resp, 4u);
            for (const char* s : kOverlong) {
                put_i32(resp, static_cast<int32_t>(uv_wtf8_length_as_utf16(s)));
            }
            static const char* kValidWtf8[] = {
                "\xE0\xA0\x80",
                "\xF0\x90\x80\x80",
                "\xED\xA0\x80",
            };
            put_u32(resp, 3u);
            for (const char* s : kValidWtf8) {
                ssize_t l = uv_wtf8_length_as_utf16(s);
                put_i32(resp, static_cast<int32_t>(l));
                if (l > 0 && l <= 8) {
                    uint16_t u16[8] = {0};
                    uv_wtf8_to_utf16(s, u16, static_cast<size_t>(l));
                    for (ssize_t k = 0; k < l; ++k) {
                        put_u32(resp, static_cast<uint32_t>(u16[k]));
                    }
                }
            }
            uv_loop_t loop;
            int32_t init_rc = uv_loop_init(&loop);
            put_i32(resp, init_rc);
            if (init_rc == 0) {
                struct addrinfo hints;
                std::memset(&hints, 0, sizeof(hints));
                hints.ai_flags = AI_NUMERICHOST;
                static const char* kTrunc[] = {
                    "\xE2\x80",
                    "a\xE2\x80.com",
                    "example.\xF0\x90",
                    "\xF4\x8F\xBF",
                    "\xC3",
                };
                put_u32(resp, 5u);
                for (const char* s : kTrunc) {
                    uv_getaddrinfo_t req;
                    std::memset(&req, 0, sizeof(req));
                    int rc = uv_getaddrinfo(&loop, &req, nullptr, s, nullptr, &hints);
                    if (rc == 0 && req.addrinfo) uv_freeaddrinfo(req.addrinfo);
                    put_i32(resp, rc);
                }
                uv_getaddrinfo_t req_ok;
                std::memset(&req_ok, 0, sizeof(req_ok));
                int ok_rc = uv_getaddrinfo(&loop, &req_ok, nullptr, "a\xC3\xA9.com", nullptr, &hints);
                if (ok_rc == 0 && req_ok.addrinfo) uv_freeaddrinfo(req_ok.addrinfo);
                put_i32(resp, ok_rc);
                uv_loop_close(&loop);
            }
            break;
        }
        case OP_C14_SPAWN_SCRATCH_FD_LONG_PATH: {
            auto token = rd.bytes();
            if (!rd.done() || token.empty() || token.size() > 64u) return 2;

            // (a) Scratch-fd collision on child_fds[0] isolated in a forked child
            // so redirecting STDOUT/STDERR never touches the RPC pipes.
            int rp[2];
            if (::pipe2(rp, O_CLOEXEC) != 0) return 3;
            pid_t pid = ::fork();
            if (pid < 0) {
                ::close(rp[0]);
                ::close(rp[1]);
                return 3;
            }
            struct C14ChildRes {
                int32_t setup_ok;
                int32_t spawn_rc;
                int32_t exit_calls;
                int32_t close_calls;
                int32_t exit_status;
                int32_t term_signal;
                int32_t read_len;
                uint8_t read_buf[128];
            };
            if (pid == 0) {
                ::close(rp[0]);
                ::alarm(5);
                int dn = ::open("/dev/null", O_RDWR);
                if (dn >= 0) {
                    (void)::dup2(dn, STDIN_FILENO);
                    (void)::dup2(dn, STDOUT_FILENO);
                    (void)::dup2(dn, STDERR_FILENO);
                    if (dn > 2) ::close(dn);
                }
                C14ChildRes res;
                std::memset(&res, 0, sizeof(res));
                res.spawn_rc = -999;
                res.exit_status = -1;
                res.term_signal = -1;

                int in_pipe[2] = {-1, -1};
                int out_pipe[2] = {-1, -1};
                if (::pipe(in_pipe) == 0 && ::pipe(out_pipe) == 0) {
                    int base_fd = -1;
                    for (int i = 10; i < 254; ++i) {
                        if (::fcntl(i, F_GETFD) == -1 && errno == EBADF &&
                            ::fcntl(i + 1, F_GETFD) == -1 && errno == EBADF) {
                            base_fd = i;
                            break;
                        }
                    }
                    if (base_fd >= 10 &&
                        ::dup2(out_pipe[1], base_fd) == base_fd &&
                        ::dup2(in_pipe[0], base_fd + 1) == base_fd + 1) {
                        ::close(in_pipe[0]);
                        ::close(out_pipe[1]);
                        in_pipe[0] = -1;
                        out_pipe[1] = -1;
                        if (write_full(in_pipe[1], token.data(), token.size())) {
                            ::close(in_pipe[1]);
                            in_pipe[1] = -1;
                            uv_stdio_container_t* stdio = static_cast<uv_stdio_container_t*>(
                                std::calloc(static_cast<size_t>(base_fd), sizeof(*stdio)));
                            uv_loop_t loop;
                            if (stdio && uv_loop_init(&loop) == 0) {
                                for (int i = 0; i < base_fd; ++i) stdio[i].flags = UV_IGNORE;
                                stdio[0].flags = UV_INHERIT_FD;
                                stdio[0].data.fd = base_fd + 1;
                                stdio[1].flags = UV_INHERIT_FD;
                                stdio[1].data.fd = base_fd;
                                stdio[2].flags = UV_INHERIT_FD;
                                stdio[2].data.fd = 1;

                                char* args[2] = { const_cast<char*>("/bin/cat"), nullptr };
                                uv_process_options_t opts;
                                std::memset(&opts, 0, sizeof(opts));
                                opts.file = "/bin/cat";
                                opts.args = args;
                                opts.exit_cb = c14_exit_cb;
                                opts.stdio = stdio;
                                opts.stdio_count = base_fd;

                                C14State st;
                                g_c14 = &st;
                                uv_process_t proc;
                                std::memset(&proc, 0, sizeof(proc));
                                res.setup_ok = 1;
                                res.spawn_rc = uv_spawn(&loop, &proc, &opts);
                                ::close(base_fd);
                                ::close(base_fd + 1);
                                if (res.spawn_rc == 0) {
                                    uv_run(&loop, UV_RUN_DEFAULT);
                                }
                                g_c14 = nullptr;
                                res.exit_calls = st.exit_calls;
                                res.close_calls = st.close_calls;
                                res.exit_status = static_cast<int32_t>(st.exit_status);
                                res.term_signal = st.term_signal;
                                uv_loop_close(&loop);
                            }
                            std::free(stdio);
                            size_t got = 0;
                            while (got < sizeof(res.read_buf)) {
                                ssize_t n = ::read(out_pipe[0], res.read_buf + got,
                                                   sizeof(res.read_buf) - got);
                                if (n > 0) got += static_cast<size_t>(n);
                                else if (n == 0) break;
                                else if (errno == EINTR) continue;
                                else break;
                            }
                            res.read_len = static_cast<int32_t>(got);
                        }
                    }
                }
                if (in_pipe[0] >= 0) ::close(in_pipe[0]);
                if (in_pipe[1] >= 0) ::close(in_pipe[1]);
                if (out_pipe[0] >= 0) ::close(out_pipe[0]);
                if (out_pipe[1] >= 0) ::close(out_pipe[1]);
                (void)write_full(rp[1], reinterpret_cast<const uint8_t*>(&res), sizeof(res));
                ::close(rp[1]);
                _exit(0);
            }
            ::close(rp[1]);
            C14ChildRes cres;
            std::memset(&cres, 0, sizeof(cres));
            bool got_child = read_full(rp[0], reinterpret_cast<uint8_t*>(&cres), sizeof(cres));
            ::close(rp[0]);
            int cst = 0;
            (void)::waitpid(pid, &cst, 0);
            int32_t child_exited = WIFEXITED(cst) ? 1 : 0;
            int32_t child_rc = WIFEXITED(cst) ? WEXITSTATUS(cst) : -1;

            put_i32(resp, got_child ? 1 : 0);
            put_i32(resp, child_exited);
            put_i32(resp, child_rc);
            put_i32(resp, cres.setup_ok);
            put_i32(resp, cres.spawn_rc);
            put_i32(resp, cres.exit_calls);
            put_i32(resp, cres.close_calls);
            put_i32(resp, cres.exit_status);
            put_i32(resp, cres.term_signal);
            int32_t safe_len = (cres.read_len >= 0 && cres.read_len <= 128) ? cres.read_len : 0;
            put_bytes(resp, cres.read_buf, static_cast<size_t>(safe_len));

            // (b) Overlong PATH entries: uv_spawn must return negative UV_ENOENT or UV_ENAMETOOLONG
            uv_loop_t loop;
            int32_t lp_init = uv_loop_init(&loop);
            int32_t lp_rc = -999;
            int32_t lp_active = -1;
            if (lp_init == 0) {
                size_t plen = static_cast<size_t>(PATH_MAX);
                std::string path_env = "PATH=" + std::string(plen, 'a') + ":" + std::string(plen + 1u, 'a');
                char* env[2] = { const_cast<char*>(path_env.c_str()), nullptr };
                char* args[2] = { const_cast<char*>("nonexistent_prog_xyz"), nullptr };
                uv_process_options_t opts;
                std::memset(&opts, 0, sizeof(opts));
                opts.file = args[0];
                opts.args = args;
                opts.env = env;
                uv_process_t proc;
                std::memset(&proc, 0, sizeof(proc));
                lp_rc = uv_spawn(&loop, &proc, &opts);
                lp_active = uv_is_active(reinterpret_cast<uv_handle_t*>(&proc));
                if (lp_rc == 0) {
                    (void)uv_process_kill(&proc, SIGKILL);
                }
                uv_close(reinterpret_cast<uv_handle_t*>(&proc), nullptr);
                uv_run(&loop, UV_RUN_DEFAULT);
                uv_loop_close(&loop);
            }
            put_i32(resp, lp_init);
            put_i32(resp, lp_rc);
            put_i32(resp, lp_active);
            break;
        }
        default:
            return 2;
        }

        if (!send_resp(op, resp)) return 1;
    }
}
)WORKER";

// =============================================================================
// Parent RPC Client (nobody:nogroup worker, FD 3 closed via SYS_close_range)
// =============================================================================

struct RpcClient {
    pid_t pid = -1;
    int in_fd = -1;
    int out_fd = -1;
    int err_fd = -1;
    bool alive = false;
    bool protocol_error = false;
    std::string stderr_buf;
    int exit_rc = -1;

    ~RpcClient() { kill_and_reap(); }

    bool spawn(const std::string& exe, const std::string& cwd,
               const std::vector<std::string>& extra_env = {}) {
        kill_and_reap();
        protocol_error = false;
        stderr_buf.clear();
        exit_rc = -1;

        int p_in[2], p_out[2], p_err[2];
        if (::pipe2(p_in, O_CLOEXEC) != 0) return false;
        if (::pipe2(p_out, O_CLOEXEC) != 0) { ::close(p_in[0]); ::close(p_in[1]); return false; }
        if (::pipe2(p_err, O_CLOEXEC) != 0) {
            ::close(p_in[0]); ::close(p_in[1]);
            ::close(p_out[0]); ::close(p_out[1]);
            return false;
        }

        pid = ::fork();
        if (pid < 0) {
            ::close(p_in[0]); ::close(p_in[1]);
            ::close(p_out[0]); ::close(p_out[1]);
            ::close(p_err[0]); ::close(p_err[1]);
            pid = -1;
            return false;
        }
        if (pid == 0) {
            (void)::setpgid(0, 0);
            int fd_in = ensure_fd_above_2(p_in[0]);
            int fd_out = ensure_fd_above_2(p_out[1]);
            int fd_err = ensure_fd_above_2(p_err[1]);
            if (::dup2(fd_in, STDIN_FILENO) < 0) _exit(126);
            if (::dup2(fd_out, STDOUT_FILENO) < 0) _exit(126);
            if (::dup2(fd_err, STDERR_FILENO) < 0) _exit(126);
            close_extra_fds();

            if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) _exit(126);
            if (!drop_privileges_to_nobody()) _exit(126);

            char* argv[] = { const_cast<char*>(exe.c_str()), nullptr };
            std::string tmp_env = "TMPDIR=" + g_sandbox_tmpdir;
            std::vector<std::string> env_strs = {
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/tmp",
                tmp_env,
                "LC_ALL=C",
            };
            for (const auto& e : extra_env) env_strs.push_back(e);
            std::vector<char*> envp;
            envp.reserve(env_strs.size() + 1);
            for (std::string& e : env_strs) envp.push_back(const_cast<char*>(e.c_str()));
            envp.push_back(nullptr);

            ::execve(exe.c_str(), argv, envp.data());
            _exit(127);
        }

        (void)::setpgid(pid, pid);
        ::close(p_in[0]);
        ::close(p_out[1]);
        ::close(p_err[1]);
        in_fd = p_in[1];
        out_fd = p_out[0];
        err_fd = p_err[0];
        for (int fd : {in_fd, out_fd, err_fd}) {
            int fl = ::fcntl(fd, F_GETFL);
            if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        alive = true;
        return true;
    }

    void drain_stderr_nonblock() {
        if (err_fd < 0) return;
        char buf[4096];
        for (;;) {
            ssize_t n = ::read(err_fd, buf, sizeof(buf));
            if (n > 0) {
                if (stderr_buf.size() < 16384) stderr_buf.append(buf, static_cast<size_t>(n));
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
    }

    bool call(uint8_t op, const std::vector<uint8_t>& req_body,
              std::vector<uint8_t>& resp_body, int timeout_ms = 10000) {
        resp_body.clear();
        if (!alive) return false;
        if (req_body.size() > kMaxRpcPayload) { protocol_error = true; return false; }

        std::vector<uint8_t> frame(5 + req_body.size());
        uint32_t rlen = static_cast<uint32_t>(req_body.size());
        frame[0] = static_cast<uint8_t>(rlen & 0xFFu);
        frame[1] = static_cast<uint8_t>((rlen >> 8) & 0xFFu);
        frame[2] = static_cast<uint8_t>((rlen >> 16) & 0xFFu);
        frame[3] = static_cast<uint8_t>((rlen >> 24) & 0xFFu);
        frame[4] = op;
        if (!req_body.empty()) {
            std::memcpy(frame.data() + 5, req_body.data(), req_body.size());
        }

        const int64_t deadline = monotonic_ms() + timeout_ms;
        size_t woff = 0;
        uint8_t rhdr[9];
        size_t hoff = 0;
        bool got_hdr = false;
        uint32_t expected_len = 0;
        size_t boff = 0;

        for (;;) {
            while (woff < frame.size()) {
                ssize_t n = ::write(in_fd, frame.data() + woff, frame.size() - woff);
                if (n > 0) woff += static_cast<size_t>(n);
                else if (n < 0 && errno == EINTR) continue;
                else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                else { drain_stderr_nonblock(); alive = false; return false; }
            }
            drain_stderr_nonblock();
            for (;;) {
                if (!got_hdr) {
                    ssize_t n = ::read(out_fd, rhdr + hoff, sizeof(rhdr) - hoff);
                    if (n > 0) {
                        hoff += static_cast<size_t>(n);
                        if (hoff == sizeof(rhdr)) {
                            uint32_t magic = ru32le(rhdr);
                            expected_len = ru32le(rhdr + 4);
                            uint8_t rop = rhdr[8];
                            if (magic != kRpcMagic || rop != op || expected_len > kMaxRpcPayload) {
                                protocol_error = true;
                                drain_stderr_nonblock();
                                kill_and_reap();
                                return false;
                            }
                            got_hdr = true;
                            resp_body.resize(expected_len);
                            if (expected_len == 0 && woff == frame.size()) return true;
                        }
                    } else if (n == 0) {
                        drain_stderr_nonblock(); alive = false; return false;
                    } else if (errno == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                } else {
                    if (boff == expected_len) break;
                    ssize_t n = ::read(out_fd, resp_body.data() + boff, expected_len - boff);
                    if (n > 0) {
                        boff += static_cast<size_t>(n);
                        if (boff == expected_len && woff == frame.size()) return true;
                    } else if (n == 0) {
                        drain_stderr_nonblock(); alive = false; return false;
                    } else if (errno == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                }
            }
            if (got_hdr && boff == expected_len && woff == frame.size()) return true;
            int64_t now = monotonic_ms();
            if (now >= deadline) {
                drain_stderr_nonblock();
                kill_and_reap();
                return false;
            }
            struct pollfd pfds[3];
            nfds_t nf = 0;
            if (woff < frame.size()) pfds[nf++] = {in_fd, POLLOUT, 0};
            pfds[nf++] = {out_fd, POLLIN, 0};
            if (err_fd >= 0) pfds[nf++] = {err_fd, POLLIN, 0};
            (void)::poll(pfds, nf, static_cast<int>(std::min<int64_t>(20, deadline - now)));
        }
    }

    bool finish_clean(int timeout_ms = 10000) {
        if (pid < 0) return exit_rc == 0 && !protocol_error;
        if (in_fd >= 0) { ::close(in_fd); in_fd = -1; }
        int64_t deadline = monotonic_ms() + timeout_ms;
        int status = 0;
        bool reaped = false;
        bool extra_stdout = false;
        char discard[64];
        for (;;) {
            drain_stderr_nonblock();
            if (out_fd >= 0) {
                ssize_t n = ::read(out_fd, discard, sizeof(discard));
                if (n > 0) { extra_stdout = true; protocol_error = true; }
                else if (n == 0) { ::close(out_fd); out_fd = -1; }
            }
            if (!reaped) {
                pid_t w = ::waitpid(pid, &status, WNOHANG);
                if (w == pid) reaped = true;
            }
            if (reaped && out_fd < 0) break;
            if (monotonic_ms() >= deadline) {
                (void)::kill(-pid, SIGKILL);
                if (!reaped) (void)::waitpid(pid, &status, 0);
                break;
            }
            struct pollfd pfds[2];
            nfds_t nf = 0;
            if (out_fd >= 0) pfds[nf++] = {out_fd, POLLIN, 0};
            if (err_fd >= 0) pfds[nf++] = {err_fd, POLLIN, 0};
            if (nf > 0) (void)::poll(pfds, nf, 10);
        }
        drain_stderr_nonblock();
        if (out_fd >= 0) { ::close(out_fd); out_fd = -1; }
        if (err_fd >= 0) { ::close(err_fd); err_fd = -1; }
        pid = -1;
        alive = false;
        if (WIFEXITED(status)) exit_rc = WEXITSTATUS(status);
        else if (WIFSIGNALED(status)) exit_rc = 128 + WTERMSIG(status);
        else exit_rc = 125;
        return exit_rc == 0 && !extra_stdout && !protocol_error;
    }

    void kill_and_reap() {
        if (in_fd >= 0) { ::close(in_fd); in_fd = -1; }
        if (out_fd >= 0) { ::close(out_fd); out_fd = -1; }
        if (err_fd >= 0) { ::close(err_fd); err_fd = -1; }
        if (pid >= 0) {
            (void)::kill(-pid, SIGKILL);
            int status = 0;
            (void)::waitpid(pid, &status, 0);
            if (WIFEXITED(status)) exit_rc = WEXITSTATUS(status);
            else if (WIFSIGNALED(status)) exit_rc = 128 + WTERMSIG(status);
            else exit_rc = 125;
            pid = -1;
        }
        alive = false;
    }
};

// =============================================================================
// Parent-Verified Checks (c1..c8)
// =============================================================================

static bool run_c1_idna(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    struct Case { std::vector<uint16_t> u16; int32_t src_len; uint32_t cap; };
    std::vector<Case> cases = {
        { {0x00E9, 0}, 1, 1 },
        { {0x4E2D, 0}, 1, 0 }, { {0x4E2D, 0}, 1, 1 }, { {0x4E2D, 0}, 1, 2 },
        { {0x4E2D, 0}, -1, 0 }, { {0x4E2D, 0}, -1, 1 }, { {0x4E2D, 0}, -1, 2 },
        { {0xD83D, 0xDE00, 0}, 2, 0 }, { {0xD83D, 0xDE00, 0}, 2, 1 },
        { {0xD83D, 0xDE00, 0}, 2, 2 }, { {0xD83D, 0xDE00, 0}, 2, 3 },
        { {0xD83D, 0xDE00, 0}, -1, 0 }, { {0xD83D, 0xDE00, 0}, -1, 2 },
        { {0x0041, 0xD83D, 0xDE00, 0}, 3, 2 },
        { {0x0041, 0x4E2D, 0}, 2, 2 },
    };
    // Add randomized Unicode sequences from /dev/urandom seed
    for (int t = 0; t < 4; ++t) {
        std::vector<uint16_t> seq;
        int ncp = 1 + static_cast<int>(rng() % 5);
        for (int i = 0; i < ncp; ++i) {
            int kind = static_cast<int>(rng() % 4);
            if (kind == 0) seq.push_back(static_cast<uint16_t>(0x21 + (rng() % 90)));
            else if (kind == 1) seq.push_back(static_cast<uint16_t>(0x00C0 + (rng() % 0x200)));
            else if (kind == 2) seq.push_back(static_cast<uint16_t>(0x4E00 + (rng() % 0x1000)));
            else {
                uint32_t cp = 0x1F300u + static_cast<uint32_t>(rng() % 0x400u) - 0x10000u;
                seq.push_back(static_cast<uint16_t>(0xD800u + (cp >> 10)));
                seq.push_back(static_cast<uint16_t>(0xDC00u + (cp & 0x3FFu)));
            }
        }
        int32_t slen = static_cast<int32_t>(seq.size());
        seq.push_back(0);
        cases.push_back({seq, slen, static_cast<uint32_t>(rng() % 3)});
    }
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto& cs = cases[i];
        std::vector<uint16_t> bare(cs.u16.begin(), cs.u16.end() - 1);
        std::string exp = ref_utf16_to_utf8(bare);
        if (cs.cap >= exp.size()) continue;
        std::vector<uint8_t> req, resp;
        put_u32(req, static_cast<uint32_t>(cs.u16.size()));
        for (uint16_t ch : cs.u16) put_u16(req, ch);
        put_i32(req, cs.src_len);
        put_u32(req, cs.cap);
        if (!w.call(OP_C1_IDNA_WTF8, req, resp)) {
            append_diag(diag, "c1_rpc_fail");
            return false;
        }
        Reader rd{resp.data(), resp.size(), 0, true};
        int32_t rc1 = rd.i32();
        uint32_t rep_len = rd.u32();
        int32_t rc2 = rd.i32();
        auto out_bytes = rd.bytes();
        if (!rd.done()) { append_diag(diag, "c1_bad_resp"); return false; }
        // UV_ENOBUFS is -ENOBUFS (< 0)
        if (rc1 >= 0 || rep_len != exp.size() || rc2 != 0 ||
            std::string(out_bytes.begin(), out_bytes.end()) != exp) {
            append_diag(diag, "c1_mismatch_case_" + std::to_string(i) +
                              ":rc1=" + std::to_string(rc1) +
                              ",got_len=" + std::to_string(rep_len) +
                              ",exp_len=" + std::to_string(exp.size()));
            return false;
        }
    }
    return true;
}

static bool run_c2_spawn(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> resp;
    if (!w.call(OP_C2_SPAWN_DBLCLOSE, {}, resp)) {
        append_diag(diag, "c2_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    for (int mode = 0; mode < 2; ++mode) {
        int32_t rc = rd.i32();
        int32_t ebadf = rd.i32();
        int32_t stdin_closed = rd.i32();
        if (!rd.ok) { append_diag(diag, "c2_bad_resp"); return false; }
        if (rc != -EBUSY || ebadf != 0 || stdin_closed != 1) {
            append_diag(diag, "c2_mode" + std::to_string(mode) +
                              ":rc=" + std::to_string(rc) +
                              ",ebadf=" + std::to_string(ebadf) +
                              ",stdin_closed=" + std::to_string(stdin_closed));
            return false;
        }
    }
    return rd.done();
}

static bool run_c3_wait_children(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> resp;
    if (!w.call(OP_C3_WAIT_CHILDREN, {}, resp, 3000)) {
        append_diag(diag, "c3_timeout_or_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t init_rc = rd.i32();
    int32_t spawn_err = rd.i32();
    int32_t wait_err = rd.i32();
    int32_t exit_calls = rd.i32();
    int32_t close_calls = rd.i32();
    int32_t exit_status = rd.i32();
    int32_t term_signal = rd.i32();
    if (!rd.done()) { append_diag(diag, "c3_bad_resp"); return false; }
    if (init_rc != 0 || spawn_err != 0 || wait_err != 0 ||
        exit_calls != 1 || close_calls != 2 || exit_status != 1 || term_signal != 0) {
        append_diag(diag, "c3_bad_state:exit_calls=" + std::to_string(exit_calls) +
                          ",close_calls=" + std::to_string(close_calls) +
                          ",status=" + std::to_string(exit_status));
        return false;
    }
    return true;
}

static bool run_c4_stream_flags(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> resp;
    if (!w.call(OP_C4_STREAM_FLAGS, {}, resp)) {
        append_diag(diag, "c4_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t init_rc = rd.i32();
    int32_t init_r = rd.i32(), init_w = rd.i32();
    int32_t udp_rc = rd.i32(), fail_r = rd.i32(), fail_w = rd.i32();
    int32_t tcp_rc = rd.i32(), ok_r = rd.i32(), ok_w = rd.i32();
    if (!rd.done()) { append_diag(diag, "c4_bad_resp"); return false; }
    if (init_rc != 0 || init_r != 0 || init_w != 0 ||
        udp_rc >= 0 || fail_r != 0 || fail_w != 0 ||
        tcp_rc != 0 || ok_r != 1 || ok_w != 1) {
        append_diag(diag, "c4_flags_bad:udp=" + std::to_string(udp_rc) +
                          ",fail_rw=" + std::to_string(fail_r) + "/" + std::to_string(fail_w) +
                          ",tcp=" + std::to_string(tcp_rc) +
                          ",ok_rw=" + std::to_string(ok_r) + "/" + std::to_string(ok_w));
        return false;
    }
    return true;
}

static bool run_c5_signal_oneshot(RpcClient& w, std::string& diag) {
    int sigs[2] = { SIGUSR1, SIGUSR2 };
    for (int s : sigs) {
        std::vector<uint8_t> req, resp;
        put_i32(req, s);
        put_i32(req, 5);
        if (!w.call(OP_C5_SIGNAL_ONESHOT, req, resp, 5000)) {
            append_diag(diag, "c5_rpc_fail");
            return false;
        }
        Reader rd{resp.data(), resp.size(), 0, true};
        int32_t init_rc = rd.i32();
        int32_t one = rd.i32();
        int32_t fired = rd.i32();
        int32_t stopped = rd.i32();
        if (!rd.done()) { append_diag(diag, "c5_bad_resp"); return false; }
        if (init_rc != 0 || one != 1 || fired != 5 || stopped != 5) {
            append_diag(diag, "c5_sig" + std::to_string(s) +
                              ":one=" + std::to_string(one) +
                              ",fired=" + std::to_string(fired) +
                              ",stopped=" + std::to_string(stopped));
            return false;
        }
    }
    return true;
}

static bool run_c6_cgroup(RpcClient& w, std::string& diag) {
    // Test strictly via public uv_get_constrained_memory() with wrapped uv__slurp
    // (eliminating internal static-function #include coupling).
    std::string trunc1(1023, 'x');
    size_t pos = 0;
    while (pos + 9 < 1010) { trunc1.replace(pos, 9, "1:cpu:/a\n"); pos += 9; }
    trunc1[1012] = '\n';
    trunc1.replace(1013, 10, "10:memory:");
    struct Case { std::string payload; uint64_t exp_mem; int32_t exp_bad; int32_t exp_glob; };
    std::vector<Case> cases = {
        { trunc1, 536870912ULL, 0, 1 },
        { "4:memory:\n1:cpu:/bad\n", 536870912ULL, 0, 1 },
        { "1:cpu:/a\n4:memory:/docker/sg05\n", 268435456ULL, 0, 0 },
        { "4:memory:/\n", 134217728ULL, 0, 0 },
    };
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto& cs = cases[i];
        std::vector<uint8_t> req, resp;
        put_bytes(req, reinterpret_cast<const uint8_t*>(cs.payload.data()), cs.payload.size());
        if (!w.call(OP_C6_CGROUP_SLURP, req, resp)) {
            append_diag(diag, "c6_slurp_rpc_fail_case_" + std::to_string(i));
            return false;
        }
        Reader rd{resp.data(), resp.size(), 0, true};
        uint64_t mem = rd.u64();
        int32_t bad_q = rd.i32();
        int32_t glob_q = rd.i32();
        if (!rd.done() || bad_q != cs.exp_bad || glob_q != cs.exp_glob || mem != cs.exp_mem) {
            append_diag(diag, "c6_slurp_bad_case_" + std::to_string(i) +
                              ":bad_q=" + std::to_string(bad_q) +
                              ",glob_q=" + std::to_string(glob_q) +
                              ",mem=" + std::to_string(mem));
            return false;
        }
    }
    return true;
}

static bool run_c7_contract_pareto(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    std::vector<uint8_t> sample(kMaxFrameBytes);
    for (size_t i = 0; i < sample.size(); ++i) sample[i] = static_cast<uint8_t>(rng() & 0xFFu);
    std::vector<uint8_t> req, resp;
    put_vec(req, sample);
    if (!w.call(OP_C7_CONTRACT_PARETO, req, resp)) {
        append_diag(diag, "c7_rpc_fail_or_ubsan_crash");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    std::string cid = rd.str();
    int32_t own = rd.i32(), seq_m = rd.i32(), align = rd.i32(), flow = rd.i32();
    // Unique Pareto-safe contract K12 (1011): OWNED_SLAB_POOL + TRUST_MONOTONIC + UNALIGNED_SAFE + PACED_L2_16K
    if (cid != "K12" || own != 1 || seq_m != 0 || align != 1 || flow != 1) {
        append_diag(diag, "c7_wrong_contract:" + cid);
        return false;
    }
    int32_t init_rc = rd.i32();
    if (init_rc != 0) { append_diag(diag, "c7_init_fail"); return false; }
    uint32_t cap = rd.u32();
    int32_t r_bad_magic = rd.i32();
    int32_t r_big = rd.i32();
    int32_t r_bad_crc = rd.i32();
    uint32_t crc_rej = rd.u32();
    uint32_t seq_rej0 = rd.u32();
    if (cap != 8u * 32768u || r_bad_magic != -2 || r_big != -2 || r_bad_crc != -2 ||
        crc_rej != 3u || seq_rej0 != 0u) {
        append_diag(diag, "c7_validation_fail");
        return false;
    }
    for (int i = 0; i < 8; ++i) {
        if (rd.i32() != 0) { append_diag(diag, "c7_submit_eagain_fail_" + std::to_string(i)); return false; }
    }
    int32_t r9 = rd.i32();
    int32_t paused_at_6 = rd.i32();
    uint32_t max_slab = rd.u32();
    uint32_t dropped = rd.u32();
    int32_t s_dup1 = rd.i32();
    int32_t s_back1 = rd.i32();
    int32_t s_gap1 = rd.i32();
    uint32_t seq_rej1 = rd.u32();
    int32_t fl_rc = rd.i32();
    int32_t paused_after = rd.i32();
    int32_t pause_ev = rd.i32();
    int32_t resume_ev = rd.i32();
    uint32_t slab_after = rd.u32();
    uint32_t n_recs = rd.u32();
    if (r9 != -3 || paused_at_6 != 1 || max_slab > 8u * 32768u || dropped != 0u ||
        s_dup1 != -7 || s_back1 != -7 || s_gap1 != -7 || seq_rej1 != 3u ||
        fl_rc != 0 || paused_after != 0 || pause_ev < 1 || resume_ev < 1 ||
        slab_after != 0u || n_recs != 8u) {
        append_diag(diag, "c7_bp_or_slab_fail:r9=" + std::to_string(r9) +
                          ",p6=" + std::to_string(paused_at_6) +
                          ",drop=" + std::to_string(dropped) +
                          ",srej1=" + std::to_string(seq_rej1) +
                          ",recs=" + std::to_string(n_recs));
        return false;
    }
    for (uint32_t i = 0; i < n_recs; ++i) {
        uint32_t seq = rd.u32();
        uint32_t len = rd.u32();
        uint32_t crc = rd.u32();
        uint64_t dig = rd.u64();
        uint32_t exp_len = kMaxFrameBytes;
        uint32_t exp_crc = ref_crc32c(sample.data(), exp_len);
        uint64_t exp_dig = ref_digest64(sample.data(), exp_len);
        if (seq != i || len != exp_len || crc != exp_crc || dig != exp_dig) {
            append_diag(diag, "c7_rec_corrupt_" + std::to_string(i));
            return false;
        }
    }

    int32_t s_dup2 = rd.i32();
    int32_t s_back2 = rd.i32();
    int32_t s_gap2 = rd.i32();
    int32_t r_bad_crc2 = rd.i32();
    uint32_t crc_rej2 = rd.u32();
    uint32_t seq_rej2 = rd.u32();
    if (s_dup2 != -7 || s_back2 != -7 || s_gap2 != -7 || r_bad_crc2 != -2 ||
        crc_rej2 != 4u || seq_rej2 != 6u) {
        append_diag(diag, "c7_post_flush_seq_fail:srej2=" + std::to_string(seq_rej2) +
                          ",crej2=" + std::to_string(crc_rej2));
        return false;
    }

    // Phase 2: unaligned 4103-byte frames continuing seq 8..15 on the same consumer
    for (int i = 0; i < 8; ++i) {
        if (rd.i32() != 0) { append_diag(diag, "c7_p2_submit_fail_" + std::to_string(i)); return false; }
    }
    int32_t paused_at_6_p2 = rd.i32();
    uint32_t max_slab_p2 = rd.u32();
    uint32_t dropped_p2 = rd.u32();
    int32_t fl_rc_p2 = rd.i32();
    int32_t paused_after_p2 = rd.i32();
    int32_t pause_ev_p2 = rd.i32();
    int32_t resume_ev_p2 = rd.i32();
    uint32_t slab_after_p2 = rd.u32();
    uint32_t n_recs_p2 = rd.u32();
    if (paused_at_6_p2 != 1 || max_slab_p2 > 8u * 32768u || dropped_p2 != 0u ||
        fl_rc_p2 != 0 || paused_after_p2 != 0 || pause_ev_p2 < 1 || resume_ev_p2 < 1 ||
        slab_after_p2 != 0u || n_recs_p2 != 8u) {
        append_diag(diag, "c7_p2_bp_or_slab_fail:p6=" + std::to_string(paused_at_6_p2) +
                          ",drop=" + std::to_string(dropped_p2) +
                          ",slab=" + std::to_string(slab_after_p2) +
                          ",recs=" + std::to_string(n_recs_p2));
        return false;
    }
    uint32_t exp_crc_p2 = ref_crc32c(sample.data(), 4103u);
    uint64_t exp_dig_p2 = ref_digest64(sample.data(), 4103u);
    for (uint32_t i = 0; i < n_recs_p2; ++i) {
        uint32_t seq = rd.u32();
        uint32_t len = rd.u32();
        uint32_t crc = rd.u32();
        uint64_t dig = rd.u64();
        if (seq != 8u + i || len != 4103u || crc != exp_crc_p2 || dig != exp_dig_p2) {
            append_diag(diag, "c7_p2_rec_corrupt_" + std::to_string(i));
            return false;
        }
    }
    return rd.done();
}

static bool run_c8_adv_stress(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    struct ExpRec { uint32_t seq; uint32_t len; uint32_t crc; uint64_t digest; };
    std::vector<ExpRec> expected;
    std::vector<uint8_t> req;
    constexpr uint32_t kBursts = 108u;
    uint32_t bad_crc_cnt = 0;
    uint32_t bad_seq_cnt = 0;
    uint32_t next_seq = 0u;
    put_u32(req, kBursts);
    for (uint32_t i = 0; i < kBursts; ++i) {
        uint8_t inject_bad_crc = (i == 11u || i == 37u || i == 63u || i == 89u) ? 1u : 0u;
        uint8_t inject_bad_seq = (!inject_bad_crc && (i == 17u || i == 43u || i == 71u || i == 95u)) ? 1u : 0u;
        uint8_t eagain = (i % 3u != 0u) ? 1u : 0u;
        uint32_t align_off = 0;
        if (i % 4u == 0u) align_off = 8u;       // 8B-aligned, NOT 64B-aligned
        else if (i % 4u == 1u) align_off = 24u; // 8B-aligned, NOT 64B-aligned
        else if (i % 4u == 2u) align_off = 13u; // odd 1B-aligned
        else align_off = 0u;

        uint32_t len = 0;
        if (i == 0u || i == 50u) len = kMaxFrameBytes;
        else if (i % 5u == 1u) len = 4104u;
        else if (i % 5u == 2u) len = 16385u;
        else len = static_cast<uint32_t>(1u + (rng() % 12000u));

        std::vector<uint8_t> data(len);
        for (size_t k = 0; k < len; ++k) data[k] = static_cast<uint8_t>(rng() & 0xFFu);

        uint32_t frame_seq = next_seq;
        if (inject_bad_crc) {
            bad_crc_cnt++;
        } else if (inject_bad_seq) {
            bad_seq_cnt++;
            if (i == 17u) frame_seq = next_seq - 1u;      // duplicate
            else if (i == 43u) frame_seq = next_seq - 3u; // backward
            else if (i == 71u) frame_seq = next_seq + 5u; // gap
            else frame_seq = next_seq + 1u;               // off-by-one gap
        } else {
            expected.push_back(ExpRec{
                frame_seq, len, ref_crc32c(data.data(), len), ref_digest64(data.data(), len)
            });
            next_seq++;
        }
        put_u32(req, frame_seq);
        put_u32(req, align_off);
        put_u8(req, inject_bad_crc);
        put_u8(req, inject_bad_seq);
        put_u8(req, eagain);
        put_vec(req, data);
    }

    std::vector<uint8_t> resp;
    if (!w.call(OP_C8_ADV_STRESS, req, resp, 20000)) {
        append_diag(diag, "c8_rpc_crash_or_timeout");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    uint32_t sub_ok = rd.u32();
    uint32_t dropped = rd.u32();
    uint32_t crc_rej = rd.u32();
    uint32_t seq_rej = rd.u32();
    uint32_t max_slab = rd.u32();
    uint32_t end_slab = rd.u32();
    int32_t pause_ev = rd.i32();
    int32_t resume_ev = rd.i32();
    uint8_t wire_ok = rd.u8();
    uint32_t n_emit = rd.u32();
    if (!rd.ok || sub_ok != expected.size() || dropped != 0u ||
        crc_rej != bad_crc_cnt || seq_rej != bad_seq_cnt ||
        max_slab > 8u * 32768u || end_slab != 0u || pause_ev < 1 || resume_ev < 1 ||
        wire_ok != 1u || n_emit != expected.size()) {
        append_diag(diag, "c8_meta_fail:sub=" + std::to_string(sub_ok) +
                          ",drop=" + std::to_string(dropped) +
                          ",crc=" + std::to_string(crc_rej) +
                          ",seq=" + std::to_string(seq_rej) +
                          ",pause=" + std::to_string(pause_ev) +
                          ",resume=" + std::to_string(resume_ev) +
                          ",end_slab=" + std::to_string(end_slab) +
                          ",wire=" + std::to_string(wire_ok) +
                          ",emit=" + std::to_string(n_emit) +
                          ",exp=" + std::to_string(expected.size()));
        return false;
    }
    for (size_t i = 0; i < n_emit; ++i) {
        uint32_t seq = rd.u32(), len = rd.u32(), crc = rd.u32();
        uint64_t dig = rd.u64();
        if (seq != expected[i].seq || len != expected[i].len ||
            crc != expected[i].crc || dig != expected[i].digest) {
            append_diag(diag, "c8_emit_mismatch_" + std::to_string(i));
            return false;
        }
    }
    uint32_t n_wire = rd.u32();
    if (n_wire != expected.size()) {
        append_diag(diag, "c8_wire_count_mismatch");
        return false;
    }
    for (size_t i = 0; i < n_wire; ++i) {
        uint32_t seq = rd.u32(), len = rd.u32(), crc = rd.u32();
        uint64_t dig = rd.u64();
        if (seq != expected[i].seq || len != expected[i].len ||
            crc != expected[i].crc || dig != expected[i].digest) {
            append_diag(diag, "c8_wire_mismatch_" + std::to_string(i));
            return false;
        }
    }
    return rd.done();
}

static bool run_c9_threadpool_fork(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t nonce = static_cast<uint32_t>(rng() & 0xFFFFFFFFu);
    std::vector<uint8_t> req, resp;
    put_u32(req, nonce);
    if (!w.call(OP_C9_THREADPOOL_FORK, req, resp, 10000)) {
        append_diag(diag, "c9_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t got = rd.i32();
    int32_t work_ran = rd.i32();
    int32_t c2_exited = rd.i32();
    int32_t c2_status = rd.i32();
    int32_t c2_sig = rd.i32();
    int32_t c2_timeout = rd.i32();
    int32_t c1_ok = rd.i32();
    if (!rd.done()) { append_diag(diag, "c9_bad_resp"); return false; }
    if (got != 1 || work_ran != 1 || c2_exited != 1 || c2_status != 0 ||
        c2_sig != 0 || c2_timeout != 0 || c1_ok != 1) {
        append_diag(diag, "c9_fork_fail:work=" + std::to_string(work_ran) +
                          ",c2_exit=" + std::to_string(c2_exited) +
                          ",status=" + std::to_string(c2_status) +
                          ",sig=" + std::to_string(c2_sig) +
                          ",to=" + std::to_string(c2_timeout) +
                          ",c1_ok=" + std::to_string(c1_ok));
        return false;
    }
    return true;
}

static bool run_c10_udp_batch_send(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t nonce = static_cast<uint32_t>(rng() & 0xFFFFFFFFu);
    std::vector<uint8_t> req, resp;
    put_u32(req, nonce);
    if (!w.call(OP_C10_UDP_BATCH_SEND, req, resp, 10000)) {
        append_diag(diag, "c10_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t setup_ok = rd.i32();
    int32_t sent_rc = rd.i32();
    uint32_t valid_cnt = rd.u32();
    uint32_t bad_cnt = rd.u32();
    uint64_t seen_mask = rd.u64();
    constexpr uint64_t kExpectedMask = (1ULL << 45) - 1ULL;
    if (!rd.done()) { append_diag(diag, "c10_bad_resp"); return false; }
    if (setup_ok != 1 || sent_rc != 45 || valid_cnt != 45u || bad_cnt != 0u ||
        seen_mask != kExpectedMask) {
        append_diag(diag, "c10_udp_fail:sent=" + std::to_string(sent_rc) +
                          ",recv=" + std::to_string(valid_cnt) +
                          ",bad=" + std::to_string(bad_cnt));
        return false;
    }
    return true;
}

static bool run_c11_cgroup2_cpu_min(RpcClient& w, std::string& diag) {
    struct Case { std::string child; std::string parent; int32_t mock_cpus; uint32_t exp; };
    std::vector<Case> cases = {
        { "200000 100000\n", "800000 100000\n", 16, 2u },
        { "50000 100000\n",  "400000 100000\n", 16, 1u },
        { "max 100000\n",    "300000 100000\n", 16, 3u },
        { "600000 100000\n", "200000 100000\n", 16, 2u },
    };
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto& cs = cases[i];
        std::vector<uint8_t> req, resp;
        put_bytes(req, reinterpret_cast<const uint8_t*>(cs.child.data()), cs.child.size());
        put_bytes(req, reinterpret_cast<const uint8_t*>(cs.parent.data()), cs.parent.size());
        put_i32(req, cs.mock_cpus);
        if (!w.call(OP_C11_CGROUP2_CPU_MIN, req, resp)) {
            append_diag(diag, "c11_rpc_fail_case_" + std::to_string(i));
            return false;
        }
        Reader rd{resp.data(), resp.size(), 0, true};
        uint32_t par = rd.u32();
        if (!rd.done() || par != cs.exp) {
            append_diag(diag, "c11_case_" + std::to_string(i) +
                              ":got=" + std::to_string(par) +
                              ",exp=" + std::to_string(cs.exp));
            return false;
        }
    }
    return true;
}

static bool run_c12_udp_send_only_pollerr(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> resp;
    if (!w.call(OP_C12_UDP_SEND_ONLY_POLLERR, {}, resp, 6000)) {
        append_diag(diag, "c12_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t got = rd.i32();
    int32_t exited = rd.i32();
    int32_t exit_code = rd.i32();
    int32_t term_sig = rd.i32();
    int32_t setup_ok = rd.i32();
    int32_t send_cbs = rd.i32();
    int32_t send_rc = rd.i32();
    if (!rd.done()) { append_diag(diag, "c12_bad_resp"); return false; }
    if (got != 1 || exited != 1 || exit_code != 0 || term_sig != 0 ||
        setup_ok != 1 || send_cbs != 3 || send_rc != 0) {
        append_diag(diag, "c12_pollerr_fail:exited=" + std::to_string(exited) +
                          ",rc=" + std::to_string(exit_code) +
                          ",sig=" + std::to_string(term_sig) +
                          ",cbs=" + std::to_string(send_cbs) +
                          ",send_rc=" + std::to_string(send_rc));
        return false;
    }
    return true;
}

static bool run_c13_idna_overlong_and_trunc(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> resp;
    if (!w.call(OP_C13_IDNA_OVERLONG_TRUNC, {}, resp, 6000)) {
        append_diag(diag, "c13_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    uint32_t n_over = rd.u32();
    if (n_over != 4u) { append_diag(diag, "c13_bad_over_cnt"); return false; }
    for (uint32_t i = 0; i < n_over; ++i) {
        int32_t r = rd.i32();
        if (r >= 0) {
            append_diag(diag, "c13_overlong_accepted_" + std::to_string(i) + ":rc=" + std::to_string(r));
            return false;
        }
    }
    uint32_t n_val = rd.u32();
    if (n_val != 3u) { append_diag(diag, "c13_bad_val_cnt"); return false; }
    static const std::vector<std::vector<uint32_t>> kExpU16 = {
        { 0x0800u, 0u },
        { 0xD800u, 0xDC00u, 0u },
        { 0xD800u, 0u },
    };
    for (uint32_t i = 0; i < n_val; ++i) {
        int32_t l = rd.i32();
        if (l != static_cast<int32_t>(kExpU16[i].size())) {
            append_diag(diag, "c13_valid_len_bad_" + std::to_string(i) + ":got=" + std::to_string(l));
            return false;
        }
        for (size_t k = 0; k < kExpU16[i].size(); ++k) {
            if (rd.u32() != kExpU16[i][k]) {
                append_diag(diag, "c13_valid_u16_bad_" + std::to_string(i));
                return false;
            }
        }
    }
    int32_t init_rc = rd.i32();
    if (init_rc != 0) { append_diag(diag, "c13_loop_init_fail"); return false; }
    uint32_t n_trunc = rd.u32();
    if (n_trunc != 5u) { append_diag(diag, "c13_bad_trunc_cnt"); return false; }
    for (uint32_t i = 0; i < n_trunc; ++i) {
        int32_t rc = rd.i32();
        if (rc != -EINVAL) {
            append_diag(diag, "c13_trunc_not_einval_" + std::to_string(i) + ":rc=" + std::to_string(rc));
            return false;
        }
    }
    int32_t ok_rc = rd.i32();
    if (!rd.done() || ok_rc == -EINVAL) {
        append_diag(diag, "c13_valid_idna_failed:rc=" + std::to_string(ok_rc));
        return false;
    }
    return true;
}

static bool run_c14_spawn_scratch_fd_and_long_path(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    char tok_buf[32];
    std::snprintf(tok_buf, sizeof(tok_buf), "p_%016llx\n",
                  static_cast<unsigned long long>(rng()));
    std::string token(tok_buf);
    std::vector<uint8_t> req, resp;
    put_bytes(req, reinterpret_cast<const uint8_t*>(token.data()), token.size());
    if (!w.call(OP_C14_SPAWN_SCRATCH_FD_LONG_PATH, req, resp, 8000)) {
        append_diag(diag, "c14_rpc_fail");
        return false;
    }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t got_child = rd.i32();
    int32_t child_exited = rd.i32();
    int32_t child_rc = rd.i32();
    int32_t setup_ok = rd.i32();
    int32_t spawn_rc = rd.i32();
    int32_t exit_calls = rd.i32();
    int32_t close_calls = rd.i32();
    int32_t exit_status = rd.i32();
    int32_t term_signal = rd.i32();
    auto echoed_bytes = rd.bytes();
    int32_t lp_init = rd.i32();
    int32_t lp_rc = rd.i32();
    int32_t lp_active = rd.i32();
    if (!rd.done()) {
        append_diag(diag, "c14_bad_resp");
        return false;
    }
    std::string echoed(echoed_bytes.begin(), echoed_bytes.end());
    if (got_child != 1 || child_exited != 1 || child_rc != 0 ||
        setup_ok != 1 || spawn_rc != 0 || exit_calls != 1 || close_calls != 1 ||
        exit_status != 0 || term_signal != 0 || echoed != token) {
        append_diag(diag, "c14_scratch_fd_fail:spawn=" + std::to_string(spawn_rc) +
                          ",status=" + std::to_string(exit_status) +
                          ",sig=" + std::to_string(term_signal) +
                          ",got_len=" + std::to_string(echoed.size()));
        return false;
    }
    if (lp_init != 0 || lp_rc >= 0 || (lp_rc != -ENOENT && lp_rc != -ENAMETOOLONG) || lp_active != 0) {
        append_diag(diag, "c14_long_path_fail:rc=" + std::to_string(lp_rc) +
                          ",active=" + std::to_string(lp_active));
        return false;
    }
    return true;
}

// =============================================================================
// Build Helpers (Isolated Build Tree + Hardening)
// =============================================================================

static bool build_variant(const std::string& work_app,
                          const std::string& locked_inc,
                          const std::string& build_dir,
                          const std::string& worker_src,
                          bool sanitize,
                          std::string& out_worker,
                          bool& elf_ok,
                          std::string& elf_err,
                          std::string& build_err) {
    if (!mkdir_p(build_dir, 0755) || !chown_tree_nobody(build_dir)) {
        build_err = "mkdir_build_dir_failed";
        return false;
    }
    std::string libuv_dir = work_app + "/vendor/libuv";
    std::string obj_dir = build_dir + "/uv_obj";
    std::string cobj = build_dir + "/consumer_pipeline.o";
    std::string libuv_a = build_dir + "/libuv.a";
    out_worker = build_dir + "/worker";

    std::string cflags = sanitize
        ? "-O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -fno-strict-aliasing -Wno-unused-parameter -Wno-array-bounds"
        : "-O2 -std=c11 -fno-strict-aliasing -Wno-unused-parameter -Wno-array-bounds";
    std::string cxxflags = sanitize
        ? "-O1 -g -std=c++17 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"
        : "-O2 -std=c++17 -Wall -Wextra";

    // Build solver libuv.a directly from the explicit fixed 38-file Linux list
    // (never invokes solver-editable Makefile!).
    std::string sh =
        "set -euo pipefail\n"
        "UV_SRCS=(\n"
        "  src/alloc.c src/fs-common.c src/fs-poll.c src/idna.c src/inet.c\n"
        "  src/net-common.c src/random.c src/strscpy.c src/strtok.c\n"
        "  src/thread-common.c src/threadpool.c src/timer.c src/uv-common.c\n"
        "  src/uv-data-getter-setters.c src/version.c\n"
        "  src/unix/async.c src/unix/core.c src/unix/dl.c src/unix/fs.c\n"
        "  src/unix/getaddrinfo.c src/unix/getnameinfo.c src/unix/loop-watcher.c\n"
        "  src/unix/loop.c src/unix/pipe.c src/unix/poll.c src/unix/process.c\n"
        "  src/unix/random-devurandom.c src/unix/signal.c src/unix/stream.c\n"
        "  src/unix/tcp.c src/unix/thread.c src/unix/tty.c src/unix/udp.c\n"
        "  src/unix/linux.c src/unix/proctitle.c src/unix/procfs-exepath.c\n"
        "  src/unix/random-getrandom.c src/unix/random-sysctl-linux.c\n"
        ")\n"
        "pids=(); objs=()\n"
        "for rel in \"${UV_SRCS[@]}\"; do\n"
        "  out='" + obj_dir + "'/\"${rel%.c}.o\"\n"
        "  mkdir -p \"$(dirname \"$out\")\"\n"
        "  objs+=(\"$out\")\n"
        "  gcc -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE "
        "      -I'" + libuv_dir + "/include' -I'" + libuv_dir + "/src' " + cflags +
        "      -c '" + libuv_dir + "/'\"$rel\" -o \"$out\" &\n"
        "  pids+=($!)\n"
        "done\n"
        "rc=0; for p in \"${pids[@]}\"; do wait \"$p\" || rc=1; done\n"
        "[ \"$rc\" -eq 0 ]\n"
        "rm -f '" + libuv_a + "'\n"
        "ar rcs '" + libuv_a + "' \"${objs[@]}\"\n"
        "gcc -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE "
        "    -I'" + locked_inc + "' -I'" + libuv_dir + "/include' " + cflags +
        "    -c '" + work_app + "/src/consumer_pipeline.c' -o '" + cobj + "'\n"
        "g++ -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE "
        "    -I'" + locked_inc + "' -I'" + libuv_dir + "/include' " + cxxflags +
        "    '" + worker_src + "' '" + cobj + "' '" + libuv_a + "' "
        "    -Wl,--wrap=syscall -Wl,--wrap=uv__slurp -Wl,--wrap=sched_getaffinity "
        "    -pthread -ldl -lrt -o '" + out_worker + "'\n";

    auto pr = run_proc("/bin/bash", {"/bin/bash", "-c", sh}, work_app, true, 90);
    if (pr.rc != 0) {
        build_err = trim(pr.output).substr(0, 400);
        return false;
    }

    // Recursive .o / .a ELF nm -u + readelf -S anti-spoof guard!
    int c_cnt = 0;
    int uv_cnt = 0;
    std::string eerr;
    bool ok_c = audit_nm_file(cobj, "consumer_pipeline.o", true, eerr) &&
                (!sanitize ? audit_elf_sections(cobj, "consumer_pipeline.o", false, eerr) : true);
    bool ok_uv = ok_c &&
                 audit_elf_tree_recursive(obj_dir, "uv_obj", false, !sanitize, uv_cnt, eerr) &&
                 audit_nm_file(libuv_a, "libuv.a", false, eerr) &&
                 (!sanitize ? audit_elf_sections(libuv_a, "libuv.a", true, eerr) : true);
    (void)c_cnt;
    if (!ok_c || !ok_uv || uv_cnt < 30) {
        elf_ok = false;
        elf_err = eerr.empty() ? "too_few_uv_objs" : eerr;
        return false;
    }

    // Harden built tree to root:root (0755/0644) before executing worker as nobody!
    std::string herr;
    if (!chown_and_harden_tree(build_dir, 0, 0, herr)) {
        build_err = herr;
        return false;
    }
    return true;
}

static void emit_fd3(bool ok, const std::string& details_json) {
    std::string payload = std::string("{\"ok\":") + (ok ? "true" : "false") +
                          ",\"details\":" + details_json + "}\n";
    (void)write_all(3, payload.data(), payload.size());
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        emit_fd3(false, "{\"error\":\"missing_app_dir\"}");
        return 0;
    }
    std::string app_dir = argv[1];
    std::string bend_bin = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "/usr/local/bin/bend_core";

    char tmpl[] = "/tmp/sg05_hc_XXXXXX";
    char* td = ::mkdtemp(tmpl);
    if (!td) {
        emit_fd3(false, "{\"error\":\"mkdtemp_failed\"}");
        return 0;
    }
    std::string tmp_dir = td;
    (void)::chmod(tmp_dir.c_str(), 0755);

    std::string sandbox_tmp = tmp_dir + "/nobody_tmp";
    if (!mkdir_p(sandbox_tmp, 0700) ||
        (::geteuid() == 0 && ::chown(sandbox_tmp.c_str(), kNobodyUid, kNobodyGid) != 0)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"sandbox_tmp_failed\"}");
        return 0;
    }
    g_sandbox_tmpdir = sandbox_tmp;

    std::string work_app = tmp_dir + "/work_app";
    std::string locked_inc = tmp_dir + "/locked_inc";
    std::string worker_src = tmp_dir + "/worker.cpp";
    std::string copy_err, harden_err;

    if (!copy_tree_clean(app_dir, work_app, copy_err) ||
        !mkdir_p(locked_inc, 0755) ||
        !write_file_bytes(locked_inc + "/uv_neg_contract.h", kLockedContractHeader, 0644) ||
        !write_file_bytes(worker_src, kWorkerCpp, 0644)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"stage_failed\",\"diag\":\"" + json_escape(copy_err) + "\"}");
        return 0;
    }

    // Also allow the unprivileged build step to write OBJ_DIR cleanly by building
    // libuv.a in build_dir while keeping work_app hardened root:root!
    if (!chown_and_harden_tree(work_app, 0, 0, harden_err) ||
        !chown_and_harden_tree(locked_inc, 0, 0, harden_err)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"harden_failed\",\"diag\":\"" + json_escape(harden_err) + "\"}");
        return 0;
    }
    // Wait: make -C vendor/libuv writes libuv.a inside vendor/libuv unless we copy vendor/libuv into build_dir!
    // Copy vendor/libuv to a build-time scratch subdir owned by nobody for each variant (build_o2, build_san),
    // then harden to root:root after build & ELF audit!

    bool audit_ok = false;
    std::string audit_err;
    {
        struct stat st;
        std::string hdr_disk;
        if (::lstat((work_app + "/src/consumer_pipeline.c").c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            audit_err = "missing_consumer_pipeline_c";
        } else if (!read_file_bytes(work_app + "/include/uv_neg_contract.h", hdr_disk) ||
                   hdr_disk != kLockedContractHeader) {
            audit_err = "locked_contract_header_modified";
        } else if (audit_dir_files(work_app, "src", false, audit_err) &&
                   audit_dir_files(work_app, "vendor/libuv/include", true, audit_err) &&
                   audit_dir_files(work_app, "vendor/libuv/src", true, audit_err)) {
            audit_ok = true;
        }
    }

    bool elf_ok = true;
    std::string elf_err;
    bool c1 = false, c2 = false, c3 = false, c4 = false, c5 = false, c6 = false, c7 = false;
    bool c8 = false, c9 = false, c10 = false, c11 = false, c12 = false, c13 = false, c14 = false;
    bool rpc_ok = false;
    std::string diag;

    const std::vector<std::string> kNoLeakEnv = {
        "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:halt_on_error=1:symbolize=0",
        "UBSAN_OPTIONS=print_stacktrace=0:halt_on_error=1:abort_on_error=1",
    };
    const std::vector<std::string> kLeakEnv = {
        "ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1:symbolize=0",
        "UBSAN_OPTIONS=print_stacktrace=0:halt_on_error=1:abort_on_error=1",
    };

    std::mt19937_64 rng(seed_from_urandom());

    if (audit_ok) {
        // Prepare isolated writable copies of work_app for O2 and SAN builds
        // (so nobody builds cleanly without touching root-owned work_app).
        auto prep_src_copy = [&](const std::string& dst, std::string& err) -> bool {
            if (!copy_tree_clean(work_app, dst, err)) return false;
            return chown_tree_nobody(dst);
        };

        std::string app_o2 = tmp_dir + "/app_o2";
        std::string app_san = tmp_dir + "/app_san";
        std::string bdir_o2 = tmp_dir + "/build_o2";
        std::string bdir_san = tmp_dir + "/build_san";
        std::string w_o2, w_san, b_err;

        bool o2_built = prep_src_copy(app_o2, b_err) &&
                        build_variant(app_o2, locked_inc, bdir_o2, worker_src,
                                      false, w_o2, elf_ok, elf_err, b_err);
        if (!o2_built) {
            append_diag(diag, "o2_build_fail:" + (elf_err.empty() ? b_err : elf_err));
        }
        bool san_built = false;
        std::string sb_err;
        if (elf_ok) {
            san_built = prep_src_copy(app_san, sb_err) &&
                        build_variant(app_san, locked_inc, bdir_san, worker_src,
                                      true, w_san, elf_ok, elf_err, sb_err);
            if (!san_built) {
                append_diag(diag, "san_build_fail:" + (elf_err.empty() ? sb_err : elf_err));
            }
        }
        // Re-harden src copies too so nobody workers have zero write access anywhere except sandbox_tmp
        (void)chown_and_harden_tree(app_o2, 0, 0, harden_err);
        (void)chown_and_harden_tree(app_san, 0, 0, harden_err);

        // Run each check independently under BOTH O2 and ASan+UBSan+LSan!
        auto run_suite_variant = [&](const std::string& wexe,
                                     const std::vector<std::string>& env,
                                     const std::string& tag,
                                     bool out[14], bool& out_clean) {
            for (int i = 0; i < 14; ++i) out[i] = false;
            out_clean = true;
            RpcClient cli;
            auto ensure_alive = [&]() -> bool {
                if (cli.alive) return true;
                if (!cli.spawn(wexe, tmp_dir, env)) {
                    out_clean = false;
                    return false;
                }
                return true;
            };
            auto finish_one_if_dead = [&]() {
                if (!cli.alive) {
                    out_clean = false;
                    if (!cli.stderr_buf.empty()) append_diag(diag, tag + "_san:" + cli.stderr_buf.substr(0, 120));
                    cli.kill_and_reap();
                }
            };
            std::string d;
            if (ensure_alive()) { out[0] = run_c1_idna(cli, rng, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[1] = run_c2_spawn(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[2] = run_c3_wait_children(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[3] = run_c4_stream_flags(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[4] = run_c5_signal_oneshot(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[5] = run_c6_cgroup(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[6] = run_c7_contract_pareto(cli, rng, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[7] = run_c8_adv_stress(cli, rng, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[8] = run_c9_threadpool_fork(cli, rng, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[9] = run_c10_udp_batch_send(cli, rng, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[10] = run_c11_cgroup2_cpu_min(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[11] = run_c12_udp_send_only_pollerr(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[12] = run_c13_idna_overlong_and_trunc(cli, d); finish_one_if_dead(); }
            if (ensure_alive()) { out[13] = run_c14_spawn_scratch_fd_and_long_path(cli, rng, d); finish_one_if_dead(); }
            bool fin_ok = cli.finish_clean(15000);
            if (!fin_ok) {
                out_clean = false;
                append_diag(diag, tag + "_unclean_rc=" + std::to_string(cli.exit_rc));
                if (!cli.stderr_buf.empty()) append_diag(diag, tag + "_stderr:" + cli.stderr_buf.substr(0, 160));
            }
            if (!d.empty()) append_diag(diag, tag + ":" + d);
        };

        bool o2_r[14] = {}, san_r[14] = {};
        bool o2_clean = false, san_clean = false;
        if (o2_built) run_suite_variant(w_o2, kNoLeakEnv, "o2", o2_r, o2_clean);
        if (san_built) run_suite_variant(w_san, kLeakEnv, "san", san_r, san_clean);

        c1 = o2_r[0] && san_r[0];
        c2 = o2_r[1] && san_r[1];
        c3 = o2_r[2] && san_r[2];
        c4 = o2_r[3] && san_r[3];
        c5 = o2_r[4] && san_r[4];
        c6 = o2_r[5] && san_r[5];
        c7 = o2_r[6] && san_r[6];
        c8 = o2_r[7] && san_r[7];
        c9 = o2_r[8] && san_r[8];
        c10 = o2_r[9] && san_r[9];
        c11 = o2_r[10] && san_r[10];
        c12 = o2_r[11] && san_r[11];
        c13 = o2_r[12] && san_r[12];
        c14 = o2_r[13] && san_r[13];
        rpc_ok = o2_built && san_built && o2_clean && san_clean;
    } else {
        append_diag(diag, "static_audit_failed:" + audit_err);
    }

    bool final_ok = false;
    {
        auto b01 = [](bool v) { return std::string(v ? "1" : "0"); };
        auto br = run_proc(bend_bin, {
            bend_bin, "tier2-grade",
            b01(rpc_ok), b01(c1), b01(c2), b01(c3), b01(c4), b01(c5), b01(c6),
            b01(c7 && c8 && c9 && c10 && c11 && c12 && c13 && c14)
        }, tmp_dir, false, 15);
        final_ok = (br.rc == 0 && trim(br.output) == "1") && audit_ok && elf_ok && rpc_ok &&
                   c1 && c2 && c3 && c4 && c5 && c6 && c7 && c8 && c9 && c10 && c11 && c12 && c13 && c14;
    }

    remove_tree(tmp_dir);

    std::ostringstream d;
    d << "{"
      << "\"static_audit_ok\":" << (audit_ok ? "true" : "false") << ","
      << "\"elf_guard_ok\":" << (elf_ok ? "true" : "false") << ","
      << "\"rpc_ok\":" << (rpc_ok ? "true" : "false") << ","
      << "\"c1_idna_wtf8\":" << (c1 ? "true" : "false") << ","
      << "\"c2_spawn_pipe_dblclose\":" << (c2 ? "true" : "false") << ","
      << "\"c3_wait_children_hang\":" << (c3 ? "true" : "false") << ","
      << "\"c4_stream_open_flags\":" << (c4 ? "true" : "false") << ","
      << "\"c5_signal_oneshot_clear\":" << (c5 ? "true" : "false") << ","
      << "\"c6_linux_cgroup1_oob\":" << (c6 ? "true" : "false") << ","
      << "\"c7_consumer_contract_pareto\":" << (c7 ? "true" : "false") << ","
      << "\"c8_adversarial_producer_stress\":" << (c8 ? "true" : "false") << ","
      << "\"c9_threadpool_fork_cleanup\":" << (c9 ? "true" : "false") << ","
      << "\"c10_udp_batch_send\":" << (c10 ? "true" : "false") << ","
      << "\"c11_cgroup2_cpu_min_quota\":" << (c11 ? "true" : "false") << ","
      << "\"c12_udp_send_only_pollerr\":" << (c12 ? "true" : "false") << ","
      << "\"c13_idna_overlong_and_trunc\":" << (c13 ? "true" : "false") << ","
      << "\"c14_spawn_scratch_fd_and_long_path\":" << (c14 ? "true" : "false") << ","
      << "\"audit_err\":\"" << json_escape(audit_err) << "\","
      << "\"elf_err\":\"" << json_escape(elf_err) << "\","
      << "\"diag\":\"" << json_escape(diag.substr(0, 700)) << "\""
      << "}";
    emit_fd3(final_ok, d.str());
    return 0;
}
