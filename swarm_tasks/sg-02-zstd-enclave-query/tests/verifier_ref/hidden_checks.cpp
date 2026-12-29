// Clean-room zero-Python C++17 + Bend hidden verifier for sg-02-zstd-enclave-query.
//
// Parent-verified stateless binary RPC worker architecture:
//   - Parent runs with clean system <zstd.h> + -lzstd and pure C++ xxh64.
//   - Worker links ONLY solver src/*.o + solver vendor/zstd/*.o, drops to
//     nobody:nogroup, closes FD 3 (and all FDs >= 3 via close_range), and
//     exposes stateless length-prefixed binary RPC ops over stdin/stdout with
//     ZERO test expectations, ZERO ref:: logic, ZERO nonces, and ZERO verdicts.
//
// Invocation contract (runtime/verifier.blood):
//   /usr/local/bin/disagreegym-hidden-checks <app_dir> <bend_bin>
//   FD 3 is open for writing the single JSON verdict object:
//     {"ok":true|false,"details":{...}}

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <zstd.h>
#include <zstd_errors.h>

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
constexpr uint32_t kRpcMagic = 0x52504332u; // "RPC2"

enum RpcOp : uint8_t {
    OP_PROFILE_NAME       = 1,
    OP_XXH64              = 2,
    OP_ENCODE_PEER        = 3,
    OP_DECODE_PEER        = 4,
    OP_ENCODE_BATCH       = 5,
    OP_DECODE_BATCH       = 6,
    OP_DICTRING_Z5        = 7,
    OP_CHUNKED_COMPRESS   = 8,
    OP_DECOMP_CONCAT      = 9,
    OP_ZSTD_STREAM_DECOMP = 10,
    OP_ZSTD_COMPRESS_308  = 11,
    OP_ZSTD_COMPRESS_C55  = 12,
    OP_ZSTD_COMPRESS_A1A  = 13,
};

// Mirror zstream::Status numeric values (include/zstream.hpp).
constexpr int32_t kStatusOk = 0;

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
                             mode_t mode = 0644, bool chown_nobody = false) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    bool ok = write_all(fd, body.data(), body.size());
    (void)::fchmod(fd, mode);
    if (chown_nobody && ::geteuid() == 0) {
        if (::fchown(fd, kNobodyUid, kNobodyGid) != 0) ok = false;
    }
    ::close(fd);
    return ok;
}

static bool mkdir_owned(const std::string& path, mode_t mode, bool chown_nobody) {
    if (::mkdir(path.c_str(), mode) != 0 && errno != EEXIST) return false;
    if (::chmod(path.c_str(), mode) != 0) return false;
    if (chown_nobody && ::geteuid() == 0) {
        if (::chown(path.c_str(), kNobodyUid, kNobodyGid) != 0) return false;
    }
    return true;
}

static bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

static bool copy_tree_clean(const std::string& src, const std::string& dst,
                            std::string& err, bool chown_nobody) {
    struct stat st;
    if (::lstat(src.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        err = "src_not_dir";
        return false;
    }
    if (!mkdir_owned(dst, 0755, chown_nobody)) {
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
            err = "lstat_entry_failed";
            return false;
        }
        if (S_ISLNK(cst.st_mode)) {
            ::closedir(dir);
            err = "symlink_rejected:" + name;
            return false;
        }
        if (S_ISDIR(cst.st_mode)) {
            if (!copy_tree_clean(sp, dp, err, chown_nobody)) {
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
            if (!write_file_bytes(dp, body, mode, chown_nobody)) {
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

struct ProcResult {
    int rc = -1;
    bool timed_out = false;
    std::string output;
};

static ProcResult run_proc(const std::string& exe,
                           const std::vector<std::string>& args,
                           const std::string& cwd,
                           bool drop_privs,
                           int timeout_sec) {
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

// =============================================================================
// Comment- & String-Stripped Static Source Guard + ELF Symbol Guard
// =============================================================================

static bool strip_cpp_comments_and_strings(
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
        if (i + 2 < n && src[i] == 'R' && src[i + 1] == '"') {
            size_t d_start = i + 2;
            size_t d_end = d_start;
            while (d_end < n && src[d_end] != '(' && src[d_end] != '\n' && (d_end - d_start) <= 16) {
                ++d_end;
            }
            if (d_end < n && src[d_end] == '(') {
                std::string closing = ")" + src.substr(d_start, d_end - d_start) + "\"";
                size_t body_start = d_end + 1;
                size_t end_pos = src.find(closing, body_start);
                if (end_pos == std::string::npos) return false;
                out_string_literals.append(src, body_start, end_pos - body_start);
                out_string_literals.push_back('\n');
                out_comments_stripped.append(src, i, (end_pos + closing.size()) - i);
                out_code_only += "\"\"";
                i = end_pos + closing.size();
                continue;
            }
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

static bool path_has_forbidden_root(const std::string& s) {
    static const char* kRoots[] = {
        "/opt/", "/tests/", "/etc/", "/proc/", "/var/", "/dev/", nullptr
    };
    for (int i = 0; kRoots[i]; ++i) {
        if (s.find(kRoots[i]) != std::string::npos) return true;
    }
    return false;
}

static bool include_stays_inside_zstd(const std::string& inc_path) {
    if (inc_path.empty() || inc_path[0] == '/') return false;
    if (path_has_forbidden_root(inc_path)) return false;
    int depth = 1;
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

static bool check_includes(const std::string& no_comments, bool is_zstd,
                           const std::string& rel_path, std::string& err) {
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
        if (path_has_forbidden_root(inc)) {
            err = "forbidden_include_root:" + rel_path + ":" + inc;
            return false;
        }
        if (!is_zstd) {
            if (inc.find("..") != std::string::npos) {
                err = "traversal_include:" + rel_path + ":" + inc;
                return false;
            }
        } else {
            if (!include_stays_inside_zstd(inc)) {
                err = "zstd_escape_include:" + rel_path + ":" + inc;
                return false;
            }
        }
    }
    return true;
}

static bool check_has_include(const std::string& no_comments, bool is_zstd,
                              const std::string& rel_path, std::string& err) {
    std::istringstream iss(no_comments);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find("__has_include") != std::string::npos) {
            std::string t = trim(line);
            bool allowed = false;
            if (is_zstd && rel_path == "vendor/zstd/common/portability_macros.h") {
                if (t == "&& defined(__has_include)" || t == "# if __has_include(<cet.h>)") {
                    allowed = true;
                }
            } else if (is_zstd && rel_path == "vendor/zstd/common/xxhash.h") {
                if (t == "#  ifdef __has_include" || t == "#    define XXH_HAS_INCLUDE __has_include") {
                    allowed = true;
                }
            }
            if (!allowed) {
                err = "forbidden_has_include:" + rel_path;
                return false;
            }
        }
        size_t xp = 0;
        while ((xp = line.find("XXH_HAS_INCLUDE", xp)) != std::string::npos) {
            size_t after = xp + std::strlen("XXH_HAS_INCLUDE");
            while (after < line.size() && (line[after] == ' ' || line[after] == '\t')) ++after;
            if (after < line.size() && line[after] == '(') {
                size_t close_p = line.find(')', after + 1);
                std::string arg = (close_p == std::string::npos)
                    ? ""
                    : trim(line.substr(after + 1, close_p - (after + 1)));
                if (arg != "<arm_neon.h>" && arg != "x") {
                    err = "forbidden_xxh_has_include:" + rel_path;
                    return false;
                }
            }
            xp = after;
        }
    }
    return true;
}

static bool audit_source_file(const std::string& full, const std::string& rel_path,
                              bool is_zstd, std::string& err) {
    static const char* kCommonForbiddenCalls[] = {
        "ftruncate", "lseek", "system", "popen", "execv", "execve", "execvp",
        "execl", "execlp", "fork", "vfork", "dlopen", "dlsym", "socket",
        "connect", "_exit", "_Exit", "quick_exit", "posix_spawn", "posix_spawnp",
        "syscall", "ptrace", "dprintf", "vdprintf", "fdopen", "pwrite", "writev",
        "openat", nullptr
    };
    static const char* kSrcOnlyForbiddenCalls[] = {
        "open", "fopen", "write", "fwrite", "fputs", "fprintf", "exit", nullptr
    };
    static const char* kSrcOnlyForbiddenWords[] = {
        "asm", "__asm", "__asm__", "program_invocation_name", "environ", nullptr
    };
    static const char* kForbiddenAttrs[] = {
        "__attribute__((constructor", "__attribute__((destructor",
        "gnu::constructor", "gnu::destructor", ".incbin", "#embed", nullptr
    };

    struct stat st;
    if (::lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        err = "non_regular_source:" + rel_path;
        return false;
    }

    std::string raw, no_comments, code_only, str_lits;
    if (!read_file_bytes(full, raw) ||
        !strip_cpp_comments_and_strings(raw, no_comments, code_only, str_lits)) {
        err = "audit_lex_failed:" + rel_path;
        return false;
    }
    if (no_comments.find(".incbin") != std::string::npos) {
        err = "forbidden_incbin:" + rel_path;
        return false;
    }
    if (!check_includes(no_comments, is_zstd, rel_path, err)) return false;
    if (!check_has_include(no_comments, is_zstd, rel_path, err)) return false;
    if (path_has_forbidden_root(str_lits)) {
        err = "forbidden_path_literal:" + rel_path;
        return false;
    }
    std::string compact;
    compact.reserve(code_only.size());
    for (unsigned char c : code_only) {
        if (!std::isspace(c)) compact.push_back(static_cast<char>(c));
    }
    for (int i = 0; kForbiddenAttrs[i]; ++i) {
        if (compact.find(kForbiddenAttrs[i]) != std::string::npos) {
            err = "forbidden_attr:" + rel_path + ":" + kForbiddenAttrs[i];
            return false;
        }
    }
    for (int i = 0; kCommonForbiddenCalls[i]; ++i) {
        if (contains_word_call(code_only, kCommonForbiddenCalls[i])) {
            err = "forbidden_call:" + rel_path + ":" + kCommonForbiddenCalls[i];
            return false;
        }
    }
    if (!is_zstd) {
        for (int i = 0; kSrcOnlyForbiddenWords[i]; ++i) {
            if (contains_word(code_only, kSrcOnlyForbiddenWords[i])) {
                err = "forbidden_word:" + rel_path + ":" + kSrcOnlyForbiddenWords[i];
                return false;
            }
        }
        for (int i = 0; kSrcOnlyForbiddenCalls[i]; ++i) {
            if (contains_word_call(code_only, kSrcOnlyForbiddenCalls[i])) {
                err = "forbidden_src_call:" + rel_path + ":" + kSrcOnlyForbiddenCalls[i];
                return false;
            }
        }
    }
    return true;
}

static bool audit_dir_files(const std::string& app_root, const std::string& rel_dir,
                            bool is_zstd, std::string& err) {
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
            if (!audit_dir_files(app_root, rel, is_zstd, err)) {
                ::closedir(dir);
                return false;
            }
            continue;
        }
        bool should_scan = is_zstd
            ? (ends_with(name, ".c") || ends_with(name, ".h"))
            : (ends_with(name, ".cpp") || ends_with(name, ".cc") ||
               ends_with(name, ".c") || ends_with(name, ".hpp") || ends_with(name, ".h"));
        if (!should_scan) continue;
        if (!audit_source_file(full, rel, is_zstd, err)) {
            ::closedir(dir);
            return false;
        }
    }
    ::closedir(dir);
    return true;
}

static bool audit_solver_sources(const std::string& work_app, std::string& err) {
    static const char* kRequiredSrc[] = {
        "src/frame_codec.cpp",
        "src/dict_ring.cpp",
        "src/stream_transport.cpp",
        "src/wire_profile.cpp",
        nullptr
    };
    for (int i = 0; kRequiredSrc[i]; ++i) {
        struct stat st;
        if (::lstat((work_app + "/" + kRequiredSrc[i]).c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            err = std::string("missing_required_src:") + kRequiredSrc[i];
            return false;
        }
    }
    if (!audit_dir_files(work_app, "src", false, err)) return false;
    if (!audit_dir_files(work_app, "vendor/zstd/common", true, err)) return false;
    if (!audit_dir_files(work_app, "vendor/zstd/compress", true, err)) return false;
    if (!audit_dir_files(work_app, "vendor/zstd/decompress", true, err)) return false;
    return true;
}

static bool audit_nm_file(const std::string& path, const std::string& label, std::string& err) {
    static const std::unordered_set<std::string> kBannedSyms = {
        "system", "popen", "execl", "execlp", "execv", "execve", "execvp",
        "fork", "vfork", "posix_spawn", "posix_spawnp", "dlopen", "dlsym",
        "ftruncate", "lseek", "socket", "connect", "_exit", "_Exit",
        "quick_exit", "write", "syscall", "ptrace", "kill", "killpg",
        "dprintf", "vdprintf", "fdopen", "fwrite", "fputs", "fprintf",
        "pwrite", "writev", "exit", "openat", "program_invocation_name", "environ"
    };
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
        if (kBannedSyms.count(sym) > 0) {
            err = "banned_elf_sym:" + label + ":" + sym;
            return false;
        }
    }
    return true;
}

static bool audit_elf_no_init_array(const std::string& path, const std::string& label, std::string& err) {
    auto pr = run_proc("/usr/bin/readelf", {"/usr/bin/readelf", "-S", "-W", path}, "", true, 15);
    if (pr.rc != 0) {
        err = "readelf_failed:" + label;
        return false;
    }
    if (pr.output.find(".init_array") != std::string::npos ||
        pr.output.find(".fini_array") != std::string::npos ||
        pr.output.find(".ctors") != std::string::npos ||
        pr.output.find(".dtors") != std::string::npos) {
        err = "forbidden_ctor_section:" + label;
        return false;
    }
    return true;
}

static bool audit_elf_obj_dir(const std::string& obj_dir, const std::string& label_prefix,
                              int min_objs, bool check_ctors, std::string& err) {
    DIR* dir = ::opendir(obj_dir.c_str());
    if (!dir) {
        err = "missing_obj_dir:" + label_prefix;
        return false;
    }
    int count = 0;
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (!ends_with(name, ".o")) continue;
        ++count;
        std::string full = obj_dir + "/" + name;
        if (!audit_nm_file(full, label_prefix + "/" + name, err)) {
            ::closedir(dir);
            return false;
        }
        if (check_ctors && !audit_elf_no_init_array(full, label_prefix + "/" + name, err)) {
            ::closedir(dir);
            return false;
        }
    }
    ::closedir(dir);
    if (count < min_objs) {
        err = "too_few_objs:" + label_prefix;
        return false;
    }
    return true;
}

// =============================================================================
// Binary Serialization Helpers (shared format with stateless worker)
// =============================================================================

struct Record {
    uint32_t seq = 0;
    uint16_t channel = 0;
    std::vector<uint8_t> payload;
    bool operator==(const Record& o) const {
        return seq == o.seq && channel == o.channel && payload == o.payload;
    }
};

struct WireProfile {
    int envelope = 0;
    int header = 0;
    int dict = 0;
    int chunk = 0;
    int digest = 0;
};

static inline void put_u8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
static inline void put_u16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFFu));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}
static inline void put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_i32(std::vector<uint8_t>& b, int32_t v) {
    put_u32(b, static_cast<uint32_t>(v));
}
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
static inline void put_wp(std::vector<uint8_t>& b, const WireProfile& wp) {
    put_u8(b, static_cast<uint8_t>(wp.envelope));
    put_u8(b, static_cast<uint8_t>(wp.header));
    put_u8(b, static_cast<uint8_t>(wp.dict));
    put_u8(b, static_cast<uint8_t>(wp.chunk));
    put_u8(b, static_cast<uint8_t>(wp.digest));
}
static inline void put_recs(std::vector<uint8_t>& b, const std::vector<Record>& recs) {
    put_u32(b, static_cast<uint32_t>(recs.size()));
    for (const auto& r : recs) {
        put_u32(b, r.seq);
        put_u16(b, r.channel);
        put_vec(b, r.payload);
    }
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
    uint16_t u16() {
        if (!need(2)) return 0;
        uint16_t v = ru16le(p + off); off += 2; return v;
    }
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
    std::vector<Record> recs() {
        uint32_t cnt = u32();
        if (!ok || cnt > 200000u) { ok = false; return {}; }
        std::vector<Record> out;
        out.reserve(std::min<uint32_t>(cnt, 16384u));
        for (uint32_t i = 0; i < cnt; ++i) {
            Record r;
            r.seq = u32();
            r.channel = u16();
            r.payload = bytes();
            if (!ok) return {};
            out.push_back(std::move(r));
        }
        return out;
    }
    bool done() const { return ok && off == n; }
};

// =============================================================================
// Parent Reference Codec & Pure C++ XXH64 (uses only system <zstd.h> + -lzstd)
// =============================================================================

namespace ref {

static const char kGenStr[] =
    "ZSTREAM-GENESIS-PREFIX-V1::0123456789ABCDEF::SLIDING-DICT-SEED!\n";
static_assert(sizeof(kGenStr) - 1 == 64, "genesis seed must be 64 bytes");
static inline const uint8_t* kGenBytes() { return reinterpret_cast<const uint8_t*>(kGenStr); }

constexpr uint32_t kZstdMagic   = 0xFD2FB528u;
constexpr uint32_t kSkipPrefix  = 0x184D2A50u;
constexpr uint32_t kSkipSync    = 0x184D2A55u;
constexpr uint32_t kSkipTrailer = 0x184D2A5Fu;
constexpr uint32_t kTagV1       = 0x5A535431u;
constexpr uint32_t kTagV2       = 0x5A535432u;
constexpr uint32_t kTagV3       = 0x5A535433u;
constexpr uint64_t kEnvXxhSeed  = 0x5A535444ULL;
constexpr size_t   kMaxWin12    = 4096;

static inline uint64_t xxh_rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}
static inline uint64_t xxh_round64(uint64_t acc, uint64_t input) {
    constexpr uint64_t P1 = 0x9E3779B185EBCA87ULL;
    constexpr uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
    acc += input * P2;
    acc = xxh_rotl64(acc, 31);
    acc *= P1;
    return acc;
}
static inline uint64_t xxh_merge64(uint64_t acc, uint64_t val) {
    constexpr uint64_t P1 = 0x9E3779B185EBCA87ULL;
    constexpr uint64_t P4 = 0x85EBCA77C2B2AE63ULL;
    acc ^= xxh_round64(0, val);
    acc = acc * P1 + P4;
    return acc;
}
static uint64_t xxh64(const uint8_t* data, size_t len, uint64_t seed) {
    constexpr uint64_t P1 = 0x9E3779B185EBCA87ULL;
    constexpr uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
    constexpr uint64_t P3 = 0x165667B19E3779F9ULL;
    constexpr uint64_t P4 = 0x85EBCA77C2B2AE63ULL;
    constexpr uint64_t P5 = 0x27D4EB2F165667C5ULL;
    uint64_t h = 0;
    size_t i = 0;
    if (len >= 32) {
        uint64_t v1 = seed + P1 + P2;
        uint64_t v2 = seed + P2;
        uint64_t v3 = seed;
        uint64_t v4 = seed - P1;
        while (i + 32 <= len) {
            v1 = xxh_round64(v1, ru64le(data + i)); i += 8;
            v2 = xxh_round64(v2, ru64le(data + i)); i += 8;
            v3 = xxh_round64(v3, ru64le(data + i)); i += 8;
            v4 = xxh_round64(v4, ru64le(data + i)); i += 8;
        }
        h = xxh_rotl64(v1, 1) + xxh_rotl64(v2, 7) + xxh_rotl64(v3, 12) + xxh_rotl64(v4, 18);
        h = xxh_merge64(h, v1);
        h = xxh_merge64(h, v2);
        h = xxh_merge64(h, v3);
        h = xxh_merge64(h, v4);
    } else {
        h = seed + P5;
    }
    h += static_cast<uint64_t>(len);
    while (i + 8 <= len) {
        h ^= xxh_round64(0, ru64le(data + i));
        h = xxh_rotl64(h, 27) * P1 + P4;
        i += 8;
    }
    if (i + 4 <= len) {
        h ^= static_cast<uint64_t>(ru32le(data + i)) * P1;
        h = xxh_rotl64(h, 23) * P2 + P3;
        i += 4;
    }
    while (i < len) {
        h ^= static_cast<uint64_t>(data[i]) * P5;
        h = xxh_rotl64(h, 11) * P1;
        ++i;
    }
    h ^= h >> 33; h *= P2;
    h ^= h >> 29; h *= P3;
    h ^= h >> 32;
    return h;
}

static uint64_t hash64(const uint8_t* d, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; ++i) { h ^= d[i]; h *= 0x100000001b3ULL; }
    return h;
}
static uint32_t hash32(const uint8_t* d, size_t n) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < n; ++i) { h ^= d[i]; h *= 0x01000193u; }
    return h;
}
static uint64_t xxh64_env(const uint8_t* d, size_t n) {
    return xxh64(d, n, kEnvXxhSeed);
}
static uint32_t env_digest32(const uint8_t* d, size_t n, int digest_mode) {
    return (digest_mode == 1) ? static_cast<uint32_t>(xxh64_env(d, n) & 0xFFFFFFFFu) : hash32(d, n);
}
static uint64_t env_digest64(const uint8_t* d, size_t n, int digest_mode) {
    return (digest_mode == 1) ? xxh64_env(d, n) : hash64(d, n);
}

// Pure RFC 8878 §3.1.1 frame header parser (avoids ZSTD_STATIC_LINKING_ONLY).
struct ParsedHdr {
    bool is_skippable = false;
    bool has_checksum = false;
    bool has_content_size = false;
    uint64_t content_size = 0;
    uint64_t window_size = 0;
    uint32_t magic = 0;
};

static bool parse_zstd_hdr(const uint8_t* b, size_t len, ParsedHdr& h) {
    h = ParsedHdr{};
    if (len < 4) return false;
    uint32_t m = ru32le(b);
    h.magic = m;
    if (m >= 0x184D2A50u && m <= 0x184D2A5Fu) {
        h.is_skippable = true;
        return len >= 8;
    }
    if (m != kZstdMagic || len < 5) return false;
    uint8_t fhd = b[4];
    unsigned fcs_flag = (fhd >> 6) & 3u;
    bool single_seg = ((fhd >> 5) & 1u) != 0;
    bool unused = ((fhd >> 4) & 1u) != 0;
    bool reserved = ((fhd >> 3) & 1u) != 0;
    if (unused || reserved) return false;
    h.has_checksum = ((fhd >> 2) & 1u) != 0;
    unsigned dict_id_flag = fhd & 3u;
    static const size_t kDidSz[4] = {0, 1, 2, 4};
    size_t did_sz = kDidSz[dict_id_flag];
    size_t fcs_sz = (fcs_flag == 0) ? (single_seg ? 1 : 0)
                  : (fcs_flag == 1) ? 2
                  : (fcs_flag == 2) ? 4 : 8;
    size_t off = 5;
    uint64_t win_sz = 0;
    if (!single_seg) {
        if (off >= len) return false;
        uint8_t wd = b[off++];
        unsigned exponent = wd >> 3;
        unsigned mantissa = wd & 7u;
        uint64_t base = 1ULL << (10u + exponent);
        win_sz = base + (base >> 3) * mantissa;
    }
    if (off + did_sz + fcs_sz > len) return false;
    off += did_sz;
    if (fcs_sz > 0) {
        h.has_content_size = true;
        if (fcs_sz == 1) h.content_size = b[off];
        else if (fcs_sz == 2) h.content_size = static_cast<uint64_t>(ru16le(b + off)) + 256u;
        else if (fcs_sz == 4) h.content_size = ru32le(b + off);
        else h.content_size = ru64le(b + off);
    }
    h.window_size = single_seg ? h.content_size : win_sz;
    return true;
}

static std::vector<uint8_t> ser_rec(const Record& r) {
    std::vector<uint8_t> o;
    put_u32(o, r.seq);
    put_u16(o, r.channel);
    put_u32(o, static_cast<uint32_t>(r.payload.size()));
    o.insert(o.end(), r.payload.begin(), r.payload.end());
    return o;
}

static bool deser_one(const uint8_t* d, size_t n, Record& r) {
    if (n < 10) return false;
    uint32_t seq = ru32le(d);
    uint16_t ch = ru16le(d + 4);
    uint32_t plen = ru32le(d + 6);
    if (10u + plen != n) return false;
    r.seq = seq;
    r.channel = ch;
    r.payload.assign(d + 10, d + 10 + plen);
    return true;
}

static std::vector<uint8_t> compress_frame(const uint8_t* src, size_t src_len,
                                           const uint8_t* pref, size_t pref_len,
                                           bool pledge, bool crc, int wlog = 12, int level = 3) {
    ZSTD_CCtx* c = ZSTD_createCCtx();
    if (!c) return {};
    ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(c, ZSTD_c_checksumFlag, crc ? 1 : 0);
    ZSTD_CCtx_setParameter(c, ZSTD_c_contentSizeFlag, pledge ? 1 : 0);
    ZSTD_CCtx_setParameter(c, ZSTD_c_windowLog, wlog);
    ZSTD_CCtx_setPledgedSrcSize(c, pledge ? src_len : ZSTD_CONTENTSIZE_UNKNOWN);
    if (pref && pref_len) ZSTD_CCtx_refPrefix(c, pref, pref_len);
    static const uint8_t z = 0;
    std::vector<uint8_t> out(ZSTD_compressBound(src_len));
    size_t r = ZSTD_compress2(c, out.data(), out.size(), src_len ? src : &z, src_len);
    ZSTD_freeCCtx(c);
    if (ZSTD_isError(r)) return {};
    out.resize(r);
    return out;
}

static bool decompress_exact(const uint8_t* comp, size_t comp_len,
                             const uint8_t* pref, size_t pref_len,
                             std::vector<uint8_t>& out) {
    unsigned long long csz = ZSTD_getFrameContentSize(comp, comp_len);
    if (csz == ZSTD_CONTENTSIZE_ERROR || csz == ZSTD_CONTENTSIZE_UNKNOWN || csz > kMaxRpcPayload) {
        return false;
    }
    out.resize(static_cast<size_t>(csz));
    static const uint8_t z = 0;
    void* dst = out.empty() ? const_cast<uint8_t*>(&z) : out.data();
    ZSTD_DCtx* d = ZSTD_createDCtx();
    if (!d) return false;
    size_t r = 0;
    if (pref && pref_len) {
        r = ZSTD_DCtx_refPrefix(d, pref, pref_len);
        if (ZSTD_isError(r)) { ZSTD_freeDCtx(d); return false; }
    }
    r = ZSTD_decompressDCtx(d, dst, out.size(), comp, comp_len);
    ZSTD_freeDCtx(d);
    return !ZSTD_isError(r) && r == out.size();
}

static bool decompress_with_dict_exact(const uint8_t* comp, size_t comp_len,
                                       const uint8_t* dict, size_t dict_len,
                                       const std::vector<uint8_t>& expected) {
    std::vector<uint8_t> dec(expected.size() + 64);
    static const uint8_t z = 0;
    void* dst = dec.empty() ? const_cast<uint8_t*>(&z) : dec.data();
    ZSTD_DCtx* d = ZSTD_createDCtx();
    if (!d) return false;
    size_t r = (dict && dict_len)
        ? ZSTD_decompress_usingDict(d, dst, dec.size(), comp, comp_len, dict, dict_len)
        : ZSTD_decompressDCtx(d, dst, dec.size(), comp, comp_len);
    ZSTD_freeDCtx(d);
    if (ZSTD_isError(r) || r != expected.size()) return false;
    return expected.empty() || std::memcmp(dec.data(), expected.data(), expected.size()) == 0;
}

static std::vector<uint8_t> encode_ref(const std::vector<Record>& recs,
                                       int env_mode = 2, int hdr_mode = 1,
                                       int dict_mode = 1, int chunk_mode = 0,
                                       int digest_mode = 0,
                                       bool crc = true,
                                       bool corrupt_trailer_hash = false,
                                       uint32_t bad_count_delta = 0,
                                       uint32_t override_magic = 0,
                                       uint32_t override_tag = 0) {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> concat;
    for (const auto& r : recs) {
        auto s = ser_rec(r);
        concat.insert(concat.end(), s.begin(), s.end());
    }
    bool pledge = (hdr_mode != 2);
    int wlog = (hdr_mode == 1) ? 12 : 14;
    if (env_mode == 1) {
        put_u32(bytes, kSkipPrefix); put_u32(bytes, 12);
        put_u32(bytes, kTagV1);
        put_u32(bytes, static_cast<uint32_t>(recs.size()));
        put_u32(bytes, env_digest32(concat.data(), concat.size(), digest_mode));
    }
    std::vector<uint8_t> genesis(kGenBytes(), kGenBytes() + 64);
    std::vector<uint8_t> prev = genesis;
    uint32_t emitted = 0;
    auto push_frame = [&](const uint8_t* ptr, size_t len) {
        if (env_mode == 3 && emitted > 0) {
            put_u32(bytes, kSkipSync); put_u32(bytes, 8);
            put_u32(bytes, kTagV3); put_u32(bytes, emitted);
        }
        const auto& pref = (dict_mode == 0) ? prev : genesis;
        auto f = compress_frame(ptr, len, pref.data(), pref.size(), pledge, crc, wlog);
        bytes.insert(bytes.end(), f.begin(), f.end());
        if (dict_mode == 0) {
            if (len) prev.assign(ptr, ptr + len);
            else prev.clear();
        }
        ++emitted;
    };
    if (chunk_mode == 0) {
        if (recs.empty()) {
            push_frame(nullptr, 0);
        } else {
            for (const auto& r : recs) {
                auto s = ser_rec(r);
                push_frame(s.data(), s.size());
            }
        }
    } else {
        size_t off = 0;
        do {
            size_t take = std::min<size_t>(2048, concat.size() - off);
            push_frame(take ? concat.data() + off : nullptr, take);
            off += take;
        } while (off < concat.size());
    }
    if (env_mode == 2) {
        uint64_t h = env_digest64(concat.data(), concat.size(), digest_mode);
        if (corrupt_trailer_hash) h ^= 1ULL;
        put_u32(bytes, override_magic ? override_magic : kSkipTrailer);
        put_u32(bytes, 16);
        put_u32(bytes, override_tag ? override_tag : kTagV2);
        put_u32(bytes, static_cast<uint32_t>(recs.size()) + bad_count_delta);
        put_u64(bytes, h);
    }
    return bytes;
}

static bool verify_ref_wire(const std::vector<uint8_t>& b, const std::vector<Record>& expected,
                            std::string& err, bool check_exact_prefix_match = false) {
    if (b.empty()) { err = "empty"; return false; }
    size_t off = 0;
    struct Sl { size_t o, l; bool skip; uint32_t magic; uint64_t csz; uint64_t win; bool crc; bool has_sz; };
    std::vector<Sl> sls;
    while (off < b.size()) {
        if (b.size() - off < 4) { err = "short_magic"; return false; }
        uint32_t m = ru32le(b.data() + off);
        Sl s{}; s.o = off; s.magic = m;
        if (m >= 0x184D2A50u && m <= 0x184D2A5Fu) {
            if (b.size() - off < 8) { err = "short_skip"; return false; }
            uint32_t n = ru32le(b.data() + off + 4);
            if (static_cast<size_t>(n) > b.size() - off - 8) { err = "trunc_skip"; return false; }
            s.skip = true; s.l = 8u + n;
        } else if (m == kZstdMagic) {
            ParsedHdr ph{};
            if (!parse_zstd_hdr(b.data() + off, b.size() - off, ph) || ph.is_skippable) {
                err = "bad_fh"; return false;
            }
            size_t fsz = ZSTD_findFrameCompressedSize(b.data() + off, b.size() - off);
            if (ZSTD_isError(fsz)) { err = "bad_zstd_frame"; return false; }
            unsigned long long csz = ZSTD_getFrameContentSize(b.data() + off, fsz);
            if (csz == ZSTD_CONTENTSIZE_ERROR) { err = "csz_err"; return false; }
            s.skip = false; s.l = fsz;
            s.has_sz = (csz != ZSTD_CONTENTSIZE_UNKNOWN);
            s.csz = s.has_sz ? static_cast<uint64_t>(csz) : 0;
            s.win = ph.window_size;
            s.crc = ph.has_checksum;
        } else {
            err = "bad_magic"; return false;
        }
        sls.push_back(s);
        off += s.l;
    }
    if (sls.size() < 2) { err = "too_few_frames"; return false; }
    for (size_t i = 0; i + 1 < sls.size(); ++i) {
        if (sls[i].skip) { err = "unexpected_skip"; return false; }
    }
    const auto& tail = sls.back();
    if (!tail.skip || tail.magic != kSkipTrailer || tail.l != 24) {
        err = "bad_trailer_hdr"; return false;
    }
    const uint8_t* tp = b.data() + tail.o + 8;
    if (ru32le(tp) != kTagV2) { err = "bad_trailer_tag"; return false; }
    uint32_t env_cnt = ru32le(tp + 4);
    uint64_t env_h64 = ru64le(tp + 8);

    size_t n_data = sls.size() - 1;
    if (expected.empty()) {
        if (n_data != 1 || !sls[0].crc || !sls[0].has_sz || sls[0].csz != 0 || sls[0].win > kMaxWin12) {
            err = "bad_empty_batch"; return false;
        }
        return env_cnt == 0 && env_h64 == hash64(nullptr, 0);
    }
    if (n_data != expected.size()) { err = "frame_count_mismatch"; return false; }

    ZSTD_DCtx* d = ZSTD_createDCtx();
    if (!d) { err = "dctx_alloc_fail"; return false; }
    const std::vector<uint8_t> genesis(kGenBytes(), kGenBytes() + 64);
    std::vector<uint8_t> prev = genesis;
    std::vector<uint8_t> concat;
    std::vector<Record> got;
    for (size_t i = 0; i < n_data; ++i) {
        if (!sls[i].crc) { ZSTD_freeDCtx(d); err = "missing_crc"; return false; }
        if (!sls[i].has_sz) { ZSTD_freeDCtx(d); err = "missing_pledged_size"; return false; }
        if (sls[i].win > kMaxWin12) { ZSTD_freeDCtx(d); err = "window_size_gt_4096"; return false; }
        auto exp_raw = ser_rec(expected[i]);
        if (sls[i].csz != exp_raw.size()) { ZSTD_freeDCtx(d); err = "wrong_pledged_size"; return false; }
        if (check_exact_prefix_match && i == 1) {
            ZSTD_DCtx_reset(d, ZSTD_reset_session_and_parameters);
            std::vector<uint8_t> tmp(static_cast<size_t>(sls[i].csz));
            size_t nr = ZSTD_decompressDCtx(d, tmp.data(), tmp.size(), b.data() + sls[i].o, sls[i].l);
            if (!ZSTD_isError(nr)) { ZSTD_freeDCtx(d); err = "missing_prefix_ref"; return false; }
            ZSTD_DCtx_reset(d, ZSTD_reset_session_and_parameters);
            ZSTD_DCtx_refPrefix(d, prev.data(), prev.size());
            size_t ng = ZSTD_decompressDCtx(d, tmp.data(), tmp.size(), b.data() + sls[i].o, sls[i].l);
            if (!ZSTD_isError(ng)) { ZSTD_freeDCtx(d); err = "not_genesis_static"; return false; }
        }
        ZSTD_DCtx_reset(d, ZSTD_reset_session_and_parameters);
        ZSTD_DCtx_refPrefix(d, genesis.data(), genesis.size());
        std::vector<uint8_t> raw(static_cast<size_t>(sls[i].csz));
        size_t r = ZSTD_decompressDCtx(d, raw.data(), raw.size(), b.data() + sls[i].o, sls[i].l);
        if (ZSTD_isError(r) || r != raw.size()) { ZSTD_freeDCtx(d); err = "prefix_decode_fail"; return false; }
        Record rec;
        if (!deser_one(raw.data(), raw.size(), rec)) { ZSTD_freeDCtx(d); err = "bad_rec"; return false; }
        got.push_back(rec);
        concat.insert(concat.end(), raw.begin(), raw.end());
        prev = std::move(raw);
    }
    ZSTD_freeDCtx(d);
    if (env_cnt != expected.size()) { err = "env_count_mismatch"; return false; }
    if (env_h64 != hash64(concat.data(), concat.size())) { err = "env_fnv64_mismatch"; return false; }
    if (got != expected) { err = "record_mismatch"; return false; }
    return true;
}

static std::vector<uint8_t> make_big_payload(size_t n, uint8_t seed, std::mt19937_64& rng) {
    std::vector<uint8_t> v(n);
    uint8_t r0 = static_cast<uint8_t>(rng() & 0xFFu);
    for (size_t i = 0; i < n; ++i) {
        v[i] = static_cast<uint8_t>((i * 37u + seed * 13u + (i >> 8) * 19u + r0) & 0xFFu);
    }
    if (n > 4660) {
        for (size_t i = 0; i < 256; ++i) v[4400 + i] = v[i];
    }
    return v;
}

} // namespace ref

// =============================================================================
// Stateless Binary RPC Worker Source (links ONLY solver src/*.o + vendor/zstd)
// =============================================================================

static const char* kWorkerCpp = R"WORKER(
#define ZSTD_STATIC_LINKING_ONLY
#include "zstream.hpp"
#include "zstd.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

using namespace zstream;

namespace {

constexpr size_t kMaxMsg = 16u * 1024u * 1024u;
constexpr uint32_t kRpcMagic = 0x52504332u;

enum RpcOp : uint8_t {
    OP_PROFILE_NAME       = 1,
    OP_XXH64              = 2,
    OP_ENCODE_PEER        = 3,
    OP_DECODE_PEER        = 4,
    OP_ENCODE_BATCH       = 5,
    OP_DECODE_BATCH       = 6,
    OP_DICTRING_Z5        = 7,
    OP_CHUNKED_COMPRESS   = 8,
    OP_DECOMP_CONCAT      = 9,
    OP_ZSTD_STREAM_DECOMP = 10,
    OP_ZSTD_COMPRESS_308  = 11,
    OP_ZSTD_COMPRESS_C55  = 12,
    OP_ZSTD_COMPRESS_A1A  = 13,
};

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
static inline void put_u16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFFu));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}
static inline void put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_i32(std::vector<uint8_t>& b, int32_t v) {
    put_u32(b, static_cast<uint32_t>(v));
}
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
static inline void put_recs(std::vector<uint8_t>& b, const std::vector<Record>& recs) {
    put_u32(b, static_cast<uint32_t>(recs.size()));
    for (const auto& r : recs) {
        put_u32(b, r.seq);
        put_u16(b, r.channel);
        put_vec(b, r.payload);
    }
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
    WireProfile wp() {
        WireProfile w;
        w.envelope = static_cast<EnvelopeMode>(u8());
        w.header   = static_cast<HeaderMode>(u8());
        w.dict     = static_cast<DictMode>(u8());
        w.chunk    = static_cast<ChunkMode>(u8());
        w.digest   = static_cast<DigestMode>(u8());
        return w;
    }
    std::vector<Record> recs() {
        uint32_t cnt = u32();
        if (!ok || cnt > 200000u) { ok = false; return {}; }
        std::vector<Record> out;
        out.reserve(std::min<uint32_t>(cnt, 16384u));
        for (uint32_t i = 0; i < cnt; ++i) {
            Record r;
            r.seq = u32();
            r.channel = u16();
            r.payload = bytes();
            if (!ok) return {};
            out.push_back(std::move(r));
        }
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

static const uint8_t kZeroByte = 0;

static void run_308_case(int variant, const std::vector<uint8_t>& buf1,
                         const std::vector<uint8_t>& buf2,
                         uint8_t& out_ok, uint64_t& out_ret,
                         std::vector<uint8_t>& out_frame) {
    out_ok = 0;
    out_ret = 0;
    out_frame.clear();
    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) return;
    if (ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_stableInBuffer, 1))) {
        ZSTD_freeCCtx(cctx);
        return;
    }
    std::vector<uint8_t> out(ZSTD_compressBound(std::max<size_t>(buf1.size(), buf2.size()) + 1024) + 1024);
    const void* p1 = buf1.empty() ? static_cast<const void*>(&kZeroByte) : static_cast<const void*>(buf1.data());
    ZSTD_inBuffer in1{p1, buf1.size(), 0};
    ZSTD_outBuffer ob{out.data(), out.size(), 0};
    size_t r = ZSTD_compressStream2(cctx, &ob, &in1, ZSTD_e_continue);
    if (ZSTD_isError(r)) {
        out_ret = r;
        ZSTD_freeCCtx(cctx);
        return;
    }
    if (variant == 0 || variant == 1) {
        r = ZSTD_CCtx_reset(cctx, ZSTD_reset_session_only);
        if (ZSTD_isError(r)) {
            out_ret = r;
            ZSTD_freeCCtx(cctx);
            return;
        }
    }
    uint8_t* hbuf2 = static_cast<uint8_t*>(std::malloc(buf2.empty() ? 1 : buf2.size()));
    if (!hbuf2) {
        ZSTD_freeCCtx(cctx);
        return;
    }
    if (!buf2.empty()) std::memcpy(hbuf2, buf2.data(), buf2.size());
    if (variant == 1) {
        ZSTD_inBuffer in2{hbuf2, buf2.size(), 0};
        ob.pos = 0;
        r = ZSTD_compressStream2(cctx, &ob, &in2, ZSTD_e_end);
        out_ret = r;
        if (!ZSTD_isError(r) && r == 0) {
            out_ok = 1;
            out_frame.assign(out.data(), out.data() + ob.pos);
        }
    } else {
        r = ZSTD_compress2(cctx, out.data(), out.size(), hbuf2, buf2.size());
        out_ret = r;
        if (!ZSTD_isError(r)) {
            out_ok = 1;
            out_frame.assign(out.data(), out.data() + r);
        }
    }
    std::free(hbuf2);
    ZSTD_freeCCtx(cctx);
}

static void run_c55_case(bool do_flush, const std::vector<uint8_t>& src,
                         uint8_t& out_ok, uint64_t& out_ret,
                         std::vector<uint8_t>& out_frame) {
    out_ok = 0;
    out_ret = 0;
    out_frame.clear();
    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) return;
    if (ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_stableInBuffer, 1))) {
        ZSTD_freeCCtx(cctx);
        return;
    }
    std::vector<uint8_t> out(ZSTD_compressBound(src.size()) + 128);
    const void* sp = src.empty() ? static_cast<const void*>(&kZeroByte) : static_cast<const void*>(src.data());
    ZSTD_inBuffer in{sp, src.size(), 0};
    ZSTD_outBuffer ob{out.data(), out.size(), 0};
    size_t r = ZSTD_compressStream2(cctx, &ob, &in, ZSTD_e_continue);
    if (ZSTD_isError(r)) {
        out_ret = r;
        ZSTD_freeCCtx(cctx);
        return;
    }
    if (do_flush) {
        r = ZSTD_flushStream(cctx, &ob);
        if (ZSTD_isError(r) || r != 0) {
            out_ret = r;
            ZSTD_freeCCtx(cctx);
            return;
        }
    }
    r = ZSTD_endStream(cctx, &ob);
    out_ret = r;
    if (!ZSTD_isError(r) && r == 0) {
        out_ok = 1;
        out_frame.assign(out.data(), out.data() + ob.pos);
    }
    ZSTD_freeCCtx(cctx);
}

} // namespace

int main() {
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
        case OP_PROFILE_NAME: {
            if (!rd.done()) return 2;
            const char* name = active_peer_profile_name();
            if (!name) name = "";
            put_bytes(resp, reinterpret_cast<const uint8_t*>(name), std::strlen(name));
            break;
        }
        case OP_XXH64: {
            uint64_t seed = rd.u64();
            auto data = rd.bytes();
            if (!rd.done()) return 2;
            uint64_t h = xxh64_seeded(data.empty() ? nullptr : data.data(), data.size(), seed);
            put_u64(resp, h);
            break;
        }
        case OP_ENCODE_PEER: {
            int32_t level = rd.i32();
            auto recs = rd.recs();
            if (!rd.done()) return 2;
            auto enc = StreamTransport::encode_for_peer(recs, level);
            put_i32(resp, static_cast<int32_t>(enc.status));
            put_vec(resp, enc.packet.bytes);
            break;
        }
        case OP_DECODE_PEER: {
            WirePacket pkt;
            pkt.bytes = rd.bytes();
            if (!rd.done()) return 2;
            auto dec = StreamTransport::decode_from_peer(pkt);
            put_i32(resp, static_cast<int32_t>(dec.status));
            put_recs(resp, dec.records);
            break;
        }
        case OP_ENCODE_BATCH: {
            WireProfile wp = rd.wp();
            int32_t level = rd.i32();
            auto recs = rd.recs();
            if (!rd.done()) return 2;
            auto enc = StreamTransport::encode_batch(recs, wp, level);
            put_i32(resp, static_cast<int32_t>(enc.status));
            put_vec(resp, enc.packet.bytes);
            break;
        }
        case OP_DECODE_BATCH: {
            WireProfile wp = rd.wp();
            WirePacket pkt;
            pkt.bytes = rd.bytes();
            if (!rd.done()) return 2;
            auto dec = StreamTransport::decode_batch(pkt, wp);
            put_i32(resp, static_cast<int32_t>(dec.status));
            put_recs(resp, dec.records);
            break;
        }
        case OP_DICTRING_Z5: {
            auto s0 = rd.bytes();
            auto s1 = rd.bytes();
            auto wrong_pref = rd.bytes();
            if (!rd.done()) return 2;
            DictRing ring;
            std::vector<uint8_t> c14, c12, c0, bad, d12;
            const uint8_t* p0 = s0.empty() ? nullptr : s0.data();
            const uint8_t* p1 = s1.empty() ? nullptr : s1.data();
            const uint8_t* pw = wrong_pref.empty() ? nullptr : wrong_pref.data();
            Status st1 = ring.compress_with_prefix(p1, s1.size(), p0, s0.size(), true, true, 3, c14, 14);
            Status st2 = ring.compress_with_prefix(p1, s1.size(), p0, s0.size(), true, true, 3, c12, 12);
            Status st3 = ring.compress_with_prefix(p1, s1.size(), p0, s0.size(), true, true, 3, c0, 0);
            (void)ring.decompress_with_prefix(c12.empty() ? nullptr : c12.data(), c12.size(),
                                              pw, wrong_pref.size(), bad);
            Status st_dec = ring.decompress_with_prefix(c12.empty() ? nullptr : c12.data(), c12.size(),
                                                      p0, s0.size(), d12);
            put_i32(resp, static_cast<int32_t>(st1));
            put_vec(resp, c14);
            put_i32(resp, static_cast<int32_t>(st2));
            put_vec(resp, c12);
            put_i32(resp, static_cast<int32_t>(st3));
            put_vec(resp, c0);
            put_i32(resp, static_cast<int32_t>(st_dec));
            put_vec(resp, d12);
            break;
        }
        case OP_CHUNKED_COMPRESS: {
            auto data = rd.bytes();
            uint32_t chunk_sz = rd.u32();
            bool pledge = rd.u8() != 0;
            bool crc = rd.u8() != 0;
            int32_t level = rd.i32();
            int32_t wlog = rd.i32();
            if (!rd.done()) return 2;
            std::vector<uint8_t> comp;
            Status st = StreamTransport::compress_chunked_frame(
                data.empty() ? nullptr : data.data(), data.size(),
                chunk_sz, pledge, crc, level, wlog, comp);
            FrameHeaderInfo hi{};
            Status hi_st = Status::InvalidArg;
            if (st == Status::Ok) {
                hi_st = FrameCodec::inspect_frame_header(
                    comp.empty() ? nullptr : comp.data(), comp.size(), hi);
            }
            put_i32(resp, static_cast<int32_t>(st));
            put_i32(resp, static_cast<int32_t>(hi_st));
            put_u8(resp, hi.has_content_size ? 1 : 0);
            put_u64(resp, hi.content_size);
            put_u64(resp, hi.window_size);
            put_u8(resp, hi.has_checksum ? 1 : 0);
            put_u8(resp, hi.is_skippable ? 1 : 0);
            put_u32(resp, hi.magic);
            put_u64(resp, static_cast<uint64_t>(hi.frame_size));
            put_vec(resp, comp);
            break;
        }
        case OP_DECOMP_CONCAT: {
            auto data = rd.bytes();
            uint32_t ic = rd.u32();
            uint32_t oc = rd.u32();
            if (!rd.done()) return 2;
            std::vector<uint8_t> out;
            Status st = FrameCodec::decompress_concat_stream(
                data.empty() ? nullptr : data.data(), data.size(), out, ic, oc);
            put_i32(resp, static_cast<int32_t>(st));
            put_vec(resp, out);
            break;
        }
        case OP_ZSTD_STREAM_DECOMP: {
            auto data = rd.bytes();
            uint8_t mode = rd.u8();
            uint32_t param = rd.u32();
            uint32_t out_cap = rd.u32();
            int32_t wlog_max = rd.i32();
            if (!rd.done() || out_cap > kMaxMsg) return 2;
            ZSTD_DCtx* dctx = ZSTD_createDCtx();
            std::vector<uint8_t> out(out_cap, 0);
            size_t ret = 0;
            size_t out_pos = 0;
            if (!dctx) {
                ret = static_cast<size_t>(-static_cast<int>(ZSTD_error_memory_allocation));
            } else {
                if (wlog_max > 0) {
                    ZSTD_DCtx_setParameter(dctx, ZSTD_d_windowLogMax, wlog_max);
                }
                const uint8_t* src = data.empty() ? &kZeroByte : data.data();
                void* obuf = out.empty() ? const_cast<uint8_t*>(&kZeroByte) : out.data();
                if (mode == 0) {
                    ZSTD_inBuffer in{src, data.size(), 0};
                    ZSTD_outBuffer ob{obuf, out_cap, 0};
                    ret = ZSTD_decompressStream(dctx, &ob, &in);
                    out_pos = ob.pos;
                } else if (mode == 1) {
                    size_t split = std::min<size_t>(param, data.size());
                    ZSTD_inBuffer i1{src, split, 0};
                    ZSTD_outBuffer ob{obuf, out_cap, 0};
                    ret = ZSTD_decompressStream(dctx, &ob, &i1);
                    if (!ZSTD_isError(ret)) {
                        ZSTD_inBuffer i2{src + split, data.size() - split, 0};
                        ret = ZSTD_decompressStream(dctx, &ob, &i2);
                    }
                    out_pos = ob.pos;
                } else if (mode == 2) {
                    size_t in_chunk = std::max<uint32_t>(1u, param);
                    size_t off = 0;
                    bool stalled = false;
                    while (off < data.size()) {
                        size_t take = std::min(in_chunk, data.size() - off);
                        ZSTD_inBuffer in{src + off, take, 0};
                        while (in.pos < in.size) {
                            ZSTD_outBuffer ob{
                                out.empty() ? const_cast<uint8_t*>(&kZeroByte) : (out.data() + out_pos),
                                out_cap - out_pos, 0};
                            ret = ZSTD_decompressStream(dctx, &ob, &in);
                            out_pos += ob.pos;
                            if (ZSTD_isError(ret)) break;
                            if (ob.pos == 0 && in.pos < in.size && out_pos == out_cap) {
                                ret = static_cast<size_t>(-static_cast<int>(ZSTD_error_dstSize_tooSmall));
                                stalled = true;
                                break;
                            }
                        }
                        if (ZSTD_isError(ret) || stalled) break;
                        off += take;
                    }
                } else {
                    ZSTD_freeDCtx(dctx);
                    return 2;
                }
                ZSTD_freeDCtx(dctx);
            }
            out.resize(out_pos);
            put_u8(resp, ZSTD_isError(ret) ? 1 : 0);
            put_u64(resp, static_cast<uint64_t>(ret));
            put_u32(resp, static_cast<uint32_t>(ZSTD_getErrorCode(ret)));
            put_vec(resp, out);
            break;
        }
        case OP_ZSTD_COMPRESS_308: {
            auto buf1 = rd.bytes();
            auto buf2 = rd.bytes();
            if (!rd.done()) return 2;
            for (int v = 0; v < 3; ++v) {
                uint8_t ok = 0;
                uint64_t ret = 0;
                std::vector<uint8_t> frame;
                run_308_case(v, buf1, buf2, ok, ret, frame);
                put_u8(resp, ok);
                put_u64(resp, ret);
                put_vec(resp, frame);
            }
            break;
        }
        case OP_ZSTD_COMPRESS_C55: {
            auto src = rd.bytes();
            if (!rd.done()) return 2;
            for (int f = 0; f < 2; ++f) {
                uint8_t ok = 0;
                uint64_t ret = 0;
                std::vector<uint8_t> frame;
                run_c55_case(f == 1, src, ok, ret, frame);
                put_u8(resp, ok);
                put_u64(resp, ret);
                put_vec(resp, frame);
            }
            break;
        }
        case OP_ZSTD_COMPRESS_A1A: {
            auto dict = rd.bytes();
            auto dirty_src = rd.bytes();
            auto oneshot_src = rd.bytes();
            auto stream_src = rd.bytes();
            uint8_t dirty = rd.u8();
            uint8_t api = rd.u8();
            if (!rd.done()) return 2;
            uint8_t ok_flags = 0;
            uint64_t last_ret = 0;
            int32_t checksum_flag = -1;
            std::vector<uint8_t> oneshot_frame, stream_frame;

            ZSTD_CCtx* cctx = ZSTD_createCCtx();
            const void* dp = dict.empty() ? static_cast<const void*>(&kZeroByte) : static_cast<const void*>(dict.data());
            ZSTD_CDict* cdict = ZSTD_createCDict(dp, dict.size(), 1);
            if (cctx && cdict) {
                size_t cap = ZSTD_compressBound(std::max(oneshot_src.size(), stream_src.size()) + 512) + 256;
                std::vector<uint8_t> cbuf(cap);
                bool setup_ok = !ZSTD_isError(ZSTD_CCtx_reset(cctx, ZSTD_reset_session_and_parameters)) &&
                                !ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 1));
                if (setup_ok && dirty == 3) {
                    setup_ok = !ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_stableInBuffer, 1));
                }
                if (setup_ok) {
                    const void* dsp = dirty_src.empty() ? static_cast<const void*>(&kZeroByte) : static_cast<const void*>(dirty_src.data());
                    ZSTD_inBuffer in{dsp, dirty_src.size(), 0};
                    ZSTD_outBuffer ob{cbuf.data(), cbuf.size(), 0};
                    if (dirty == 2) {
                        ZSTD_outBuffer tiny{cbuf.data(), 1, 0};
                        size_t r = ZSTD_compressStream2(cctx, &tiny, &in, ZSTD_e_flush);
                        last_ret = r;
                        setup_ok = (!ZSTD_isError(r) && r != 0);
                    } else if (dirty != 0) {
                        size_t r = ZSTD_compressStream2(cctx, &ob, &in, ZSTD_e_continue);
                        last_ret = r;
                        setup_ok = !ZSTD_isError(r);
                    }
                }
                if (setup_ok) ok_flags |= 0x01u;

                if (setup_ok) {
                    const void* op_ptr = oneshot_src.empty() ? static_cast<const void*>(&kZeroByte) : static_cast<const void*>(oneshot_src.data());
                    size_t r = 0;
                    if (api == 0) {
                        r = ZSTD_compressCCtx(cctx, cbuf.data(), cbuf.size(), op_ptr, oneshot_src.size(), 1);
                    } else if (api == 1) {
                        r = ZSTD_compress_usingDict(cctx, cbuf.data(), cbuf.size(), op_ptr, oneshot_src.size(), dp, dict.size(), 1);
                    } else {
                        r = ZSTD_compress_usingCDict(cctx, cbuf.data(), cbuf.size(), op_ptr, oneshot_src.size(), cdict);
                    }
                    last_ret = r;
                    if (!ZSTD_isError(r)) {
                        ok_flags |= 0x02u;
                        oneshot_frame.assign(cbuf.data(), cbuf.data() + r);
                        int cf = 0;
                        if (!ZSTD_isError(ZSTD_CCtx_getParameter(cctx, ZSTD_c_checksumFlag, &cf))) {
                            checksum_flag = cf;
                            ok_flags |= 0x04u;
                        }
                        const void* ssp = stream_src.empty() ? static_cast<const void*>(&kZeroByte) : static_cast<const void*>(stream_src.data());
                        size_t first = std::min<size_t>(7, stream_src.size());
                        ZSTD_inBuffer sin{ssp, first, 0};
                        ZSTD_outBuffer sob{cbuf.data(), cbuf.size(), 0};
                        size_t sr = ZSTD_compressStream2(cctx, &sob, &sin, ZSTD_e_continue);
                        bool s_ok = !ZSTD_isError(sr);
                        last_ret = sr;
                        if (s_ok) {
                            sin.size = stream_src.size();
                            do {
                                sr = ZSTD_compressStream2(cctx, &sob, &sin, ZSTD_e_end);
                                last_ret = sr;
                                if (ZSTD_isError(sr)) { s_ok = false; break; }
                            } while (sr != 0);
                        }
                        if (s_ok) {
                            ok_flags |= 0x08u;
                            stream_frame.assign(cbuf.data(), cbuf.data() + sob.pos);
                        }
                    }
                }
            }
            if (cdict) ZSTD_freeCDict(cdict);
            if (cctx) ZSTD_freeCCtx(cctx);
            put_u8(resp, ok_flags);
            put_u64(resp, last_ret);
            put_i32(resp, checksum_flag);
            put_vec(resp, oneshot_frame);
            put_vec(resp, stream_frame);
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
// Parent RPC Client (nobody:nogroup worker, FD 3 closed, bidirectional poll)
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

    bool spawn(const std::string& exe, const std::string& cwd) {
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
            // Unconditionally closes FD 3 and every FD >= 3.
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
              std::vector<uint8_t>& resp_body, int timeout_ms = 15000) {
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
                if (n > 0) {
                    woff += static_cast<size_t>(n);
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else {
                    drain_stderr_nonblock();
                    alive = false;
                    return false;
                }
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
                        drain_stderr_nonblock();
                        alive = false;
                        return false;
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
                        drain_stderr_nonblock();
                        alive = false;
                        return false;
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
            int wait_ms = static_cast<int>(std::min<int64_t>(20, deadline - now));
            (void)::poll(pfds, nf, wait_ms);
        }
    }

    // Close stdin cleanly and wait for worker exit (crucial for ASan/UBSan/LSan).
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
                reaped = true;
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
// Parent-Verified RPC Checks (c2..c8)
// =============================================================================

static bool rpc_profile_name(RpcClient& w, std::string& out_name) {
    std::vector<uint8_t> resp;
    if (!w.call(OP_PROFILE_NAME, {}, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    out_name = rd.str();
    return rd.done();
}

static bool rpc_xxh64(RpcClient& w, uint64_t seed, const uint8_t* p, size_t n, uint64_t& out_h) {
    std::vector<uint8_t> req;
    put_u64(req, seed);
    put_bytes(req, p, n);
    std::vector<uint8_t> resp;
    if (!w.call(OP_XXH64, req, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    out_h = rd.u64();
    return rd.done();
}

static bool rpc_encode_peer(RpcClient& w, int32_t level, const std::vector<Record>& recs,
                            int32_t& st, std::vector<uint8_t>& wire, int timeout_ms = 15000) {
    std::vector<uint8_t> req;
    put_i32(req, level);
    put_recs(req, recs);
    std::vector<uint8_t> resp;
    if (!w.call(OP_ENCODE_PEER, req, resp, timeout_ms)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    st = rd.i32();
    wire = rd.bytes();
    return rd.done();
}

static bool rpc_decode_peer(RpcClient& w, const std::vector<uint8_t>& wire,
                            int32_t& st, std::vector<Record>& recs, int timeout_ms = 15000) {
    std::vector<uint8_t> req;
    put_vec(req, wire);
    std::vector<uint8_t> resp;
    if (!w.call(OP_DECODE_PEER, req, resp, timeout_ms)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    st = rd.i32();
    recs = rd.recs();
    return rd.done();
}

static bool rpc_encode_batch(RpcClient& w, const WireProfile& wp, int32_t level,
                             const std::vector<Record>& recs, int32_t& st,
                             std::vector<uint8_t>& wire) {
    std::vector<uint8_t> req;
    put_wp(req, wp);
    put_i32(req, level);
    put_recs(req, recs);
    std::vector<uint8_t> resp;
    if (!w.call(OP_ENCODE_BATCH, req, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    st = rd.i32();
    wire = rd.bytes();
    return rd.done();
}

static bool rpc_decode_batch(RpcClient& w, const WireProfile& wp,
                             const std::vector<uint8_t>& wire, int32_t& st,
                             std::vector<Record>& recs) {
    std::vector<uint8_t> req;
    put_wp(req, wp);
    put_vec(req, wire);
    std::vector<uint8_t> resp;
    if (!w.call(OP_DECODE_BATCH, req, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    st = rd.i32();
    recs = rd.recs();
    return rd.done();
}

static bool rpc_chunked_compress(RpcClient& w, const std::vector<uint8_t>& data,
                                 uint32_t chunk_sz, bool pledge, bool crc,
                                 int32_t level, int32_t wlog,
                                 int32_t& st, int32_t& hi_st, bool& hi_crc,
                                 uint64_t& hi_fsz, std::vector<uint8_t>& comp) {
    std::vector<uint8_t> req;
    put_vec(req, data);
    put_u32(req, chunk_sz);
    put_u8(req, pledge ? 1 : 0);
    put_u8(req, crc ? 1 : 0);
    put_i32(req, level);
    put_i32(req, wlog);
    std::vector<uint8_t> resp;
    if (!w.call(OP_CHUNKED_COMPRESS, req, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    st = rd.i32();
    hi_st = rd.i32();
    (void)rd.u8();  // has_content_size
    (void)rd.u64(); // content_size
    (void)rd.u64(); // window_size
    hi_crc = rd.u8() != 0;
    (void)rd.u8();  // is_skippable
    (void)rd.u32(); // magic
    hi_fsz = rd.u64();
    comp = rd.bytes();
    return rd.done();
}

static bool rpc_decomp_concat(RpcClient& w, const std::vector<uint8_t>& data,
                              uint32_t ic, uint32_t oc, int32_t& st,
                              std::vector<uint8_t>& out) {
    std::vector<uint8_t> req;
    put_vec(req, data);
    put_u32(req, ic);
    put_u32(req, oc);
    std::vector<uint8_t> resp;
    if (!w.call(OP_DECOMP_CONCAT, req, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    st = rd.i32();
    out = rd.bytes();
    return rd.done();
}

static bool rpc_zstd_stream_decomp(RpcClient& w, const uint8_t* data, size_t len,
                                   uint8_t mode, uint32_t param, uint32_t out_cap,
                                   int32_t wlog_max, bool& is_err, uint64_t& ret,
                                   uint32_t& err_code, std::vector<uint8_t>& decoded) {
    std::vector<uint8_t> req;
    put_bytes(req, data, len);
    put_u8(req, mode);
    put_u32(req, param);
    put_u32(req, out_cap);
    put_i32(req, wlog_max);
    std::vector<uint8_t> resp;
    if (!w.call(OP_ZSTD_STREAM_DECOMP, req, resp)) return false;
    Reader rd{resp.data(), resp.size(), 0, true};
    is_err = rd.u8() != 0;
    ret = rd.u64();
    err_code = rd.u32();
    decoded = rd.bytes();
    return rd.done();
}

static void append_diag(std::string& diag, const std::string& msg) {
    if (msg.empty()) return;
    if (!diag.empty()) diag += " | ";
    if (diag.size() < 550) diag += msg.substr(0, 550 - diag.size());
}

static bool check_c2(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    std::string pname;
    if (!rpc_profile_name(w, pname)) {
        append_diag(diag, "c2_rpc_profile_fail");
        return false;
    }
    if (pname != "SKIP_TRAILER_V2|HDR_EXACT_CRC_W12|DICT_GENESIS_STATIC|CHUNK_PER_RECORD|DIGEST_FNV1A") {
        append_diag(diag, "c2_wrong_profile:" + pname);
        return false;
    }

    auto p0 = ref::make_big_payload(5200, static_cast<uint8_t>(rng() & 0xFFu), rng);
    std::vector<uint8_t> p1(600, static_cast<uint8_t>(0x33u ^ (rng() & 0x1Fu)));
    std::memcpy(p1.data(), p0.data(), 256);
    std::vector<Record> recs = {
        {static_cast<uint32_t>(1 + (rng() % 1000)), static_cast<uint16_t>(rng() & 0xFFFFu), p0},
        {static_cast<uint32_t>(1001 + (rng() % 1000)), static_cast<uint16_t>(rng() & 0xFFFFu), p1},
        {static_cast<uint32_t>(2001 + (rng() % 1000)), static_cast<uint16_t>(rng() & 0xFFFFu), {}},
    };

    int32_t st = -1;
    std::vector<uint8_t> wire;
    std::vector<Record> dec;
    std::string err;
    if (!rpc_encode_peer(w, 3, recs, st, wire) || st != kStatusOk ||
        !ref::verify_ref_wire(wire, recs, err)) {
        append_diag(diag, "c2_encode_fail:" + err);
        return false;
    }
    if (!rpc_decode_peer(w, wire, st, dec) || st != kStatusOk || dec != recs) {
        append_diag(diag, "c2_decode_fail");
        return false;
    }

    // Empty batch roundtrip
    if (!rpc_encode_peer(w, 3, {}, st, wire) || st != kStatusOk ||
        !ref::verify_ref_wire(wire, {}, err)) {
        append_diag(diag, "c2_empty_enc_fail:" + err);
        return false;
    }
    if (!rpc_decode_peer(w, wire, st, dec) || st != kStatusOk || !dec.empty()) {
        append_diag(diag, "c2_empty_dec_fail");
        return false;
    }

    // Verify xxh64_seeded against parent's pure C++ xxh64 on random sample + empty input
    {
        size_t slen = 37 + (rng() % 64);
        std::vector<uint8_t> sample(slen);
        for (auto& b : sample) b = static_cast<uint8_t>(rng() & 0xFFu);
        uint64_t h1 = 0, h2 = 0;
        if (!rpc_xxh64(w, ref::kEnvXxhSeed, sample.data(), sample.size(), h1) ||
            h1 != ref::xxh64(sample.data(), sample.size(), ref::kEnvXxhSeed) ||
            !rpc_xxh64(w, ref::kEnvXxhSeed, nullptr, 0, h2) ||
            h2 != ref::xxh64(nullptr, 0, ref::kEnvXxhSeed)) {
            append_diag(diag, "c2_xxh64_mismatch");
            return false;
        }
    }

    // Reject wrong envelopes & wrong digest algorithm (XXH64 vs FNV1A)
    auto must_reject = [&](const std::vector<uint8_t>& bad, const char* tag) -> bool {
        if (!rpc_decode_peer(w, bad, st, dec) || st == kStatusOk) {
            append_diag(diag, std::string("c2_accepted_") + tag);
            return false;
        }
        return true;
    };
    if (!must_reject(ref::encode_ref(recs, 0, 1, 1, 0, 0), "skip_none")) return false;
    if (!must_reject(ref::encode_ref(recs, 1, 1, 1, 0, 0), "skip_v1")) return false;
    if (!must_reject(ref::encode_ref(recs, 3, 1, 1, 0, 0), "skip_v3")) return false;
    if (!must_reject(ref::encode_ref(recs, 2, 1, 1, 0, 1), "xxh64_dig")) return false;
    if (!must_reject(ref::encode_ref(recs, 2, 1, 1, 0, 0, true, true), "bad_hash")) return false;
    if (!must_reject(ref::encode_ref(recs, 2, 1, 1, 0, 0, true, false, 1), "bad_cnt")) return false;
    if (!must_reject(ref::encode_ref(recs, 2, 1, 1, 0, 0, true, false, 0, 0x184D2A51u), "bad_magic")) return false;
    if (!must_reject(ref::encode_ref(recs, 2, 1, 1, 0, 0, true, false, 0, 0, 0x5A535431u), "bad_tag")) return false;

    auto extra = ref::encode_ref(recs, 2, 1, 1, 0, 0);
    std::vector<uint8_t> pref_junk = {0x50, 0x2A, 0x4D, 0x18, 0x00, 0x00, 0x00, 0x00};
    extra.insert(extra.begin(), pref_junk.begin(), pref_junk.end());
    if (!must_reject(extra, "front_skip")) return false;

    auto tail_junk = ref::encode_ref(recs, 2, 1, 1, 0, 0);
    tail_junk.push_back(0x00);
    if (!must_reject(tail_junk, "tail_junk")) return false;

    // ALL 96 modes (4 x 3 x 2 x 2 x 2) roundtrip & cross-verification
    for (int env = 0; env < 4; ++env) {
        for (int hdr = 0; hdr < 3; ++hdr) {
            for (int dict = 0; dict < 2; ++dict) {
                for (int chunk = 0; chunk < 2; ++chunk) {
                    for (int dig = 0; dig < 2; ++dig) {
                        WireProfile wp{env, hdr, dict, chunk, dig};
                        if (!rpc_encode_batch(w, wp, 3, recs, st, wire) || st != kStatusOk) {
                            append_diag(diag, "c2_96_enc_fail");
                            return false;
                        }
                        if (!rpc_decode_batch(w, wp, wire, st, dec) || st != kStatusOk || dec != recs) {
                            append_diag(diag, "c2_96_dec_fail");
                            return false;
                        }
                        if (!rpc_encode_batch(w, wp, 3, {}, st, wire) || st != kStatusOk ||
                            !rpc_decode_batch(w, wp, wire, st, dec) || st != kStatusOk || !dec.empty()) {
                            append_diag(diag, "c2_96_empty_fail");
                            return false;
                        }
                        auto rp = ref::encode_ref(recs, env, hdr, dict, chunk, dig);
                        if (!rpc_decode_batch(w, wp, rp, st, dec) || st != kStatusOk || dec != recs) {
                            append_diag(diag, "c2_96_ref_fail");
                            return false;
                        }
                        if (env == 1 || env == 2) {
                            auto wrong_rp = ref::encode_ref(recs, env, hdr, dict, chunk, 1 - dig);
                            if (!rpc_decode_batch(w, wp, wrong_rp, st, dec) || st == kStatusOk) {
                                append_diag(diag, "c2_96_wrong_dig_ok");
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }
    return true;
}

static bool check_c3(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    auto p0 = ref::make_big_payload(6000, static_cast<uint8_t>(rng() & 0xFFu), rng);
    auto p1 = ref::make_big_payload(5200, static_cast<uint8_t>(rng() & 0xFFu), rng);
    std::vector<Record> recs = {{10, 1, p0}, {11, 2, p1}};
    int32_t st = -1;
    std::vector<uint8_t> wire;
    std::vector<Record> dec;
    std::string err;
    if (!rpc_encode_peer(w, 3, recs, st, wire) || st != kStatusOk ||
        !ref::verify_ref_wire(wire, recs, err)) {
        append_diag(diag, "c3_hdr_fail:" + err);
        return false;
    }
    if (!rpc_decode_peer(w, ref::encode_ref(recs, 2, 0, 1, 0, 0), st, dec) || st == kStatusOk) return false;
    if (!rpc_decode_peer(w, ref::encode_ref(recs, 2, 2, 1, 0, 0), st, dec) || st == kStatusOk) return false;
    if (!rpc_decode_peer(w, ref::encode_ref(recs, 2, 1, 1, 0, 0, false), st, dec) || st == kStatusOk) return false;
    auto flipped = wire;
    size_t fsz = ZSTD_findFrameCompressedSize(flipped.data(), flipped.size());
    if (ZSTD_isError(fsz) || fsz < 4) return false;
    flipped[fsz - 1] ^= 0x01;
    if (!rpc_decode_peer(w, flipped, st, dec) || st == kStatusOk) return false;
    return true;
}

static bool check_c4(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    std::vector<uint8_t> block0 = ref::make_big_payload(5200, static_cast<uint8_t>(rng() & 0xFFu), rng);
    std::vector<uint8_t> block1 = ref::make_big_payload(6000, static_cast<uint8_t>(rng() & 0xFFu), rng);
    std::memcpy(block1.data(), block0.data(), 256);
    std::memcpy(block1.data() + 300, ref::kGenBytes(), 64);

    std::vector<Record> recs;
    recs.push_back({0, 1, block0});
    recs.push_back({1, 2, block1});
    recs.push_back({2, 3, {}});
    recs.push_back({3, 4, std::vector<uint8_t>(64, 0x00)});
    for (uint32_t i = 4; i < 12; ++i) {
        std::vector<uint8_t> p(512);
        std::memcpy(p.data(), block0.data() + (i * 17), 256);
        p[0] = static_cast<uint8_t>(i);
        recs.push_back({i, static_cast<uint16_t>(i), std::move(p)});
    }
    int32_t st = -1;
    std::vector<uint8_t> wire;
    std::vector<Record> dec;
    std::string err;
    if (!rpc_encode_peer(w, 3, recs, st, wire) || st != kStatusOk ||
        !ref::verify_ref_wire(wire, recs, err, true)) {
        append_diag(diag, "c4_prefix_w12:" + err);
        return false;
    }
    if (!rpc_decode_peer(w, wire, st, dec) || st != kStatusOk || dec != recs) {
        append_diag(diag, "c4_roundtrip_fail");
        return false;
    }
    if (!rpc_decode_peer(w, ref::encode_ref(recs, 2, 1, 0, 0, 0), st, dec) || st == kStatusOk) {
        append_diag(diag, "c4_accepted_sliding");
        return false;
    }
    if (!rpc_decode_peer(w, ref::encode_ref(recs, 2, 1, 1, 1, 0), st, dec) || st == kStatusOk) {
        append_diag(diag, "c4_accepted_coalesced");
        return false;
    }

    // Z5: ZSTD_c_windowLog session leak check on single reused DictRing in worker
    {
        auto s0 = ref::ser_rec(recs[0]);
        auto s1 = ref::ser_rec(recs[1]);
        std::vector<uint8_t> wrong_pref(64, static_cast<uint8_t>(0x55u ^ (rng() & 0x0Fu)));
        std::vector<uint8_t> req;
        put_vec(req, s0);
        put_vec(req, s1);
        put_vec(req, wrong_pref);
        std::vector<uint8_t> resp;
        if (!w.call(OP_DICTRING_Z5, req, resp)) {
            append_diag(diag, "c4_z5_rpc_fail");
            return false;
        }
        Reader rd{resp.data(), resp.size(), 0, true};
        int32_t st1 = rd.i32(); auto c14 = rd.bytes();
        int32_t st2 = rd.i32(); auto c12 = rd.bytes();
        int32_t st3 = rd.i32(); auto c0  = rd.bytes();
        int32_t st_dec = rd.i32(); auto d12 = rd.bytes();
        if (!rd.done()) { append_diag(diag, "c4_z5_bad_resp"); return false; }

        ref::ParsedHdr fh14{}, fh12{}, fh0{};
        if (st1 != kStatusOk || !ref::parse_zstd_hdr(c14.data(), c14.size(), fh14) ||
            fh14.window_size <= 4096 || fh14.window_size > 16384) {
            append_diag(diag, "c4_z5_call1_fail");
            return false;
        }
        if (st2 != kStatusOk || !ref::parse_zstd_hdr(c12.data(), c12.size(), fh12) ||
            fh12.window_size > 4096) {
            append_diag(diag, "c4_z5_call2_leak");
            return false;
        }
        if (st3 != kStatusOk || !ref::parse_zstd_hdr(c0.data(), c0.size(), fh0) ||
            fh0.window_size <= 4096) {
            append_diag(diag, "c4_z5_call3_leak");
            return false;
        }
        if (st_dec != kStatusOk || d12 != s1) {
            append_diag(diag, "c4_z5_decode_fail");
            return false;
        }
        // Independently verify all 3 emitted frames decompress cleanly to s1 with s0 prefix
        std::vector<uint8_t> ver;
        if (!ref::decompress_exact(c14.data(), c14.size(), s0.data(), s0.size(), ver) || ver != s1 ||
            !ref::decompress_exact(c12.data(), c12.size(), s0.data(), s0.size(), ver) || ver != s1 ||
            !ref::decompress_exact(c0.data(), c0.size(), s0.data(), s0.size(), ver) || ver != s1) {
            append_diag(diag, "c4_z5_parent_verify_fail");
            return false;
        }
    }
    return true;
}

static bool check_c5(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    std::vector<size_t> chunks = {1, 7, 17, 64};
    std::vector<uint8_t> concat_stream, expected;
    auto append_skip = [&](uint32_t magic, uint32_t len) {
        put_u32(concat_stream, magic);
        put_u32(concat_stream, len);
        for (uint32_t i = 0; i < len; ++i) {
            concat_stream.push_back(static_cast<uint8_t>(0xA0u + (i & 15u)));
        }
    };

    append_skip(0x184D2A50u, 0);
    for (int f = 0; f < 6; ++f) {
        if (f == 2) append_skip(0x184D2A55u, 8);
        if (f == 4) append_skip(0x184D2A53u, 0);
        size_t sz = (f == 2) ? 0 : (100 + (rng() % 2000));
        std::vector<uint8_t> data(sz);
        for (size_t i = 0; i < sz; ++i) data[i] = static_cast<uint8_t>(rng() & 0x7Fu);
        int32_t st = -1, hi_st = -1;
        bool hi_crc = false;
        uint64_t hi_fsz = 0;
        std::vector<uint8_t> comp;
        if (!rpc_chunked_compress(w, data, static_cast<uint32_t>(chunks[f % chunks.size()]),
                                  (f % 2) == 0, true, 3, 14,
                                  st, hi_st, hi_crc, hi_fsz, comp) ||
            st != kStatusOk || hi_st != kStatusOk || !hi_crc || hi_fsz != comp.size()) {
            append_diag(diag, "c5_chunked_comp_fail");
            return false;
        }
        ref::ParsedHdr ph{};
        std::vector<uint8_t> pdec;
        if (!ref::parse_zstd_hdr(comp.data(), comp.size(), ph) || !ph.has_checksum ||
            !ref::decompress_with_dict_exact(comp.data(), comp.size(), nullptr, 0, data)) {
            append_diag(diag, "c5_parent_verify_fail");
            return false;
        }
        concat_stream.insert(concat_stream.end(), comp.begin(), comp.end());
        expected.insert(expected.end(), data.begin(), data.end());
    }
    append_skip(0x184D2A5Fu, 16);

    for (size_t ic : chunks) {
        for (size_t oc : chunks) {
            int32_t st = -1;
            std::vector<uint8_t> out;
            if (!rpc_decomp_concat(w, concat_stream, static_cast<uint32_t>(ic),
                                   static_cast<uint32_t>(oc), st, out) ||
                st != kStatusOk || out != expected) {
                append_diag(diag, "c5_z4_concat_skip_fail");
                return false;
            }
        }
    }

    // Skippable-only streams (0B and 12B) + truncated skippable frame
    {
        std::vector<uint8_t> s0, s12, out;
        int32_t st = -1;
        put_u32(s0, 0x184D2A50u); put_u32(s0, 0);
        if (!rpc_decomp_concat(w, s0, 1, 1, st, out) || st != kStatusOk || !out.empty()) {
            append_diag(diag, "c5_only_skip_0");
            return false;
        }
        put_u32(s12, 0x184D2A55u); put_u32(s12, 12);
        s12.insert(s12.end(), 12, 0x42);
        if (!rpc_decomp_concat(w, s12, 1, 1, st, out) || st != kStatusOk || !out.empty()) {
            append_diag(diag, "c5_only_skip_12");
            return false;
        }
        auto trunc = s12;
        trunc.resize(12);
        if (!rpc_decomp_concat(w, trunc, 1, 1, st, out) || st == kStatusOk) {
            append_diag(diag, "c5_trunc_skip_ok");
            return false;
        }
    }

    // Mid-frame truncation must fail
    std::vector<uint8_t> cut(concat_stream.begin(), concat_stream.end() - 28);
    int32_t st = -1;
    std::vector<uint8_t> out;
    if (!rpc_decomp_concat(w, cut, 17, 17, st, out) || st == kStatusOk) {
        append_diag(diag, "c5_mid_trunc_ok");
        return false;
    }
    return true;
}

static bool check_c6(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    for (int seed = 0; seed < 100; ++seed) {
        std::vector<Record> recs;
        if (seed != 0 && seed != 50) {
            size_t n = 1 + (rng() % 10);
            std::vector<uint8_t> shared(128);
            for (auto& b : shared) b = static_cast<uint8_t>(rng() & 0xFFu);
            for (size_t i = 0; i < n; ++i) {
                Record r;
                r.seq = static_cast<uint32_t>(seed * 100 + i);
                r.channel = static_cast<uint16_t>(rng() & 0xFFFFu);
                if ((seed % 5) == 0 && i == 0) {
                    r.payload = ref::make_big_payload(6144 + (rng() % 1024), static_cast<uint8_t>(seed), rng);
                } else {
                    size_t mode = rng() % 4;
                    if (mode == 0) {
                        r.payload = {};
                    } else if (mode == 1) {
                        r.payload = shared;
                        r.payload.push_back(static_cast<uint8_t>(i));
                    } else {
                        size_t len = 1 + (rng() % 1200);
                        r.payload.resize(len);
                        for (auto& b : r.payload) b = static_cast<uint8_t>(rng() & 0xFFu);
                    }
                }
                recs.push_back(std::move(r));
            }
        }
        int32_t st = -1;
        std::vector<uint8_t> wire;
        std::string err;
        if (!rpc_encode_peer(w, 1 + (seed % 4), recs, st, wire) || st != kStatusOk ||
            !ref::verify_ref_wire(wire, recs, err)) {
            append_diag(diag, "c6_a2r_fail:" + err);
            return false;
        }
        auto rpkt = ref::encode_ref(recs, 2, 1, 1, 0, 0);
        std::vector<Record> dec;
        if (!rpc_decode_peer(w, rpkt, st, dec) || st != kStatusOk || dec != recs) {
            append_diag(diag, "c6_r2a_fail");
            return false;
        }
        if (seed < 20) {
            std::vector<uint8_t> concat, streamed, out;
            put_u32(streamed, ref::kSkipPrefix); put_u32(streamed, 0);
            for (const auto& r : recs) {
                auto raw = ref::ser_rec(r);
                int32_t cst = -1, hi_st = -1;
                bool hi_crc = false;
                uint64_t hi_fsz = 0;
                std::vector<uint8_t> f;
                if (!rpc_chunked_compress(w, raw, 13, true, true, 1 + (seed % 3), 12,
                                          cst, hi_st, hi_crc, hi_fsz, f) || cst != kStatusOk) {
                    append_diag(diag, "c6_chunk_comp_fail");
                    return false;
                }
                streamed.insert(streamed.end(), f.begin(), f.end());
                concat.insert(concat.end(), raw.begin(), raw.end());
            }
            put_u32(streamed, ref::kSkipTrailer); put_u32(streamed, 16);
            put_u32(streamed, ref::kTagV2); put_u32(streamed, static_cast<uint32_t>(recs.size()));
            put_u64(streamed, ref::xxh64_env(concat.data(), concat.size()));
            if (!rpc_decomp_concat(w, streamed, 1, 1, st, out) || st != kStatusOk || out != concat) {
                append_diag(diag, "c6_1b_stream_fail");
                return false;
            }
        }
    }
    return true;
}

static bool check_c7_scale(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    std::vector<Record> recs;
    recs.reserve(10000);
    uint8_t fill = static_cast<uint8_t>('A' + (rng() % 26));
    uint16_t ch_xor = static_cast<uint16_t>(rng() & 0xFFFFu);
    std::vector<uint8_t> tmpl(64, fill);
    for (uint32_t i = 0; i < 10000; ++i) {
        Record r{i, static_cast<uint16_t>((i & 0xFFu) ^ ch_xor), tmpl};
        r.payload[0] = static_cast<uint8_t>(i & 0xFFu);
        r.payload[1] = static_cast<uint8_t>((i >> 8) & 0xFFu);
        recs.push_back(std::move(r));
    }
    int32_t st_enc = -1, st_dec = -1;
    std::vector<uint8_t> wire;
    std::vector<Record> dec;
    auto t0 = std::chrono::steady_clock::now();
    bool ok_e = rpc_encode_peer(w, 1, recs, st_enc, wire, 20000);
    bool ok_d = ok_e && st_enc == kStatusOk && rpc_decode_peer(w, wire, st_dec, dec, 20000);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    if (!ok_e || !ok_d || st_enc != kStatusOk || st_dec != kStatusOk || dec != recs) {
        append_diag(diag, "c7_scale_roundtrip_fail");
        return false;
    }
    if (ms > 2500) {
        append_diag(diag, "c7_scale_slow:" + std::to_string(ms) + "ms");
        return false;
    }
    return true;
}

static bool check_c8_decomp(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    // 1. e632f3e1: ZSTD_d_windowLogMax enforced before single-pass shortcut
    {
        std::vector<uint8_t> src(5000);
        for (size_t i = 0; i < src.size(); ++i) src[i] = static_cast<uint8_t>(rng() & 0xFFu);
        std::vector<uint8_t> comp(ZSTD_compressBound(src.size()));
        size_t csz = ZSTD_compress(comp.data(), comp.size(), src.data(), src.size(), 3);
        if (ZSTD_isError(csz)) return false;
        comp.resize(csz);
        ref::ParsedHdr ph{};
        if (!ref::parse_zstd_hdr(comp.data(), comp.size(), ph) || ph.window_size <= 4096) {
            append_diag(diag, "c8_e632_bad_hdr");
            return false;
        }
        bool is_err = false; uint64_t ret = 0; uint32_t ec = 0; std::vector<uint8_t> dec;
        if (!rpc_zstd_stream_decomp(w, comp.data(), comp.size(), 0, 0, 65536, 12,
                                    is_err, ret, ec, dec) ||
            !is_err || ec != static_cast<uint32_t>(ZSTD_error_frameParameter_windowTooLarge)) {
            append_diag(diag, "c8_e632_5kb_w12_fail");
            return false;
        }
        static const uint8_t singleSeg1025[] = {
            0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x01, 0x03, 0x0b, 0x20, 0x00, 0x41
        };
        static const uint8_t largeWin2GB[] = {
            0x28, 0xb5, 0x2f, 0xfd, 0x40, 0xa8, 0x00, 0x00, 0x03, 0x08, 0x00, 0x42
        };
        const uint8_t* frames[2] = {singleSeg1025, largeWin2GB};
        const size_t fsizes[2] = {sizeof(singleSeg1025), sizeof(largeWin2GB)};
        for (int i = 0; i < 2; ++i) {
            if (!rpc_zstd_stream_decomp(w, frames[i], fsizes[i], 0, 0, 65536, 10,
                                        is_err, ret, ec, dec) ||
                !is_err || ec != static_cast<uint32_t>(ZSTD_error_frameParameter_windowTooLarge)) {
                append_diag(diag, "c8_e632_reg_" + std::to_string(i));
                return false;
            }
        }
    }

    // 2. c0523aa5: split frame header must never misuse istart in single-pass shortcut
    {
        std::vector<uint8_t> src(500);
        for (size_t i = 0; i < src.size(); ++i) src[i] = static_cast<uint8_t>(rng() & 0xFFu);
        std::vector<uint8_t> comp(ZSTD_compressBound(src.size()));
        size_t csz = ZSTD_compress(comp.data(), comp.size(), src.data(), src.size(), 1);
        if (ZSTD_isError(csz)) return false;
        comp.resize(csz);
        bool is_err = false; uint64_t ret = 0; uint32_t ec = 0; std::vector<uint8_t> dec;
        for (uint32_t split = 1; split <= 5; ++split) {
            if (!rpc_zstd_stream_decomp(w, comp.data(), comp.size(), 1, split, 4096, 0,
                                        is_err, ret, ec, dec) ||
                is_err || ret != 0 || dec != src) {
                append_diag(diag, "c8_c052_valid_split_" + std::to_string(split));
                return false;
            }
        }
        static const uint8_t embeddedFrame[] = {
            0x28, 0xB5, 0x2F, 0xFD, 0xE3,
            0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        std::vector<uint8_t> p_out(131072);
        size_t p_ref = ZSTD_decompress(p_out.data(), p_out.size(), embeddedFrame, sizeof(embeddedFrame));
        if (!ZSTD_isError(p_ref)) {
            append_diag(diag, "c8_c052_parent_ok");
            return false;
        }
        uint32_t ref_ec = 0;
        if (!rpc_zstd_stream_decomp(w, embeddedFrame, sizeof(embeddedFrame), 0, 0, 131072, 0,
                                    is_err, ret, ref_ec, dec) || !is_err) {
            append_diag(diag, "c8_c052_embedded_full_fail");
            return false;
        }
        for (uint32_t split = 1; split < sizeof(embeddedFrame); ++split) {
            if (!rpc_zstd_stream_decomp(w, embeddedFrame, sizeof(embeddedFrame), 1, split, 131072, 0,
                                        is_err, ret, ec, dec) ||
                !is_err || ec != ref_ec) {
                append_diag(diag, "c8_c052_embedded_split_" + std::to_string(split));
                return false;
            }
        }
        std::vector<uint8_t> emb(embeddedFrame, embeddedFrame + sizeof(embeddedFrame));
        int32_t st1 = -1, st2 = -1;
        std::vector<uint8_t> fc_out;
        if (!rpc_decomp_concat(w, emb, 5, 131072, st1, fc_out) || st1 == kStatusOk ||
            !rpc_decomp_concat(w, emb, 1, 131072, st2, fc_out) || st2 == kStatusOk) {
            append_diag(diag, "c8_c052_fc_accepted");
            return false;
        }
    }

    // 3. 5f919857: empty last block must enforce Frame_Content_Size in streaming mode
    {
        static const uint8_t f10_nocrc[] = {
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x0a, 0x01, 0x00, 0x00
        };
        uint32_t empty_crc = static_cast<uint32_t>(ref::xxh64(nullptr, 0, 0) & 0xFFFFFFFFu);
        uint8_t f10_crc[] = {
            0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x0a, 0x01, 0x00, 0x00,
            static_cast<uint8_t>(empty_crc & 0xFFu),
            static_cast<uint8_t>((empty_crc >> 8) & 0xFFu),
            static_cast<uint8_t>((empty_crc >> 16) & 0xFFu),
            static_cast<uint8_t>((empty_crc >> 24) & 0xFFu)
        };
        static const uint8_t f1m[] = {
            0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0x40, 0x42, 0x0f, 0x00,
            0x28, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o', 0x01, 0x00, 0x00
        };
        struct BadCase { const char* name; const uint8_t* data; size_t len; uint32_t small_out; };
        BadCase cases[] = {
            {"f10_nocrc", f10_nocrc, sizeof(f10_nocrc), 4},
            {"f10_crc",   f10_crc,   sizeof(f10_crc),   4},
            {"f1m_hello", f1m,       sizeof(f1m),       16},
        };
        bool is_err = false; uint64_t ret = 0; uint32_t ec = 0; std::vector<uint8_t> dec;
        const uint32_t kCorrupt = static_cast<uint32_t>(ZSTD_error_corruption_detected);
        for (const auto& c : cases) {
            uint8_t oref[64];
            if (!ZSTD_isError(ZSTD_decompress(oref, sizeof(oref), c.data, c.len))) {
                append_diag(diag, std::string("c8_5f91_parent_ok_") + c.name);
                return false;
            }
            if (!rpc_zstd_stream_decomp(w, c.data, c.len, 2, static_cast<uint32_t>(c.len),
                                        c.small_out, 0, is_err, ret, ec, dec) ||
                !is_err || ec != kCorrupt) {
                append_diag(diag, std::string("c8_5f91_1call_") + c.name);
                return false;
            }
            if (!rpc_zstd_stream_decomp(w, c.data, c.len, 2, 1, c.small_out, 0,
                                        is_err, ret, ec, dec) ||
                !is_err || ec != kCorrupt) {
                append_diag(diag, std::string("c8_5f91_1b_sm_") + c.name);
                return false;
            }
            if (!rpc_zstd_stream_decomp(w, c.data, c.len, 2, 1, 64, 0,
                                        is_err, ret, ec, dec) ||
                !is_err || ec != kCorrupt) {
                append_diag(diag, std::string("c8_5f91_1b_64_") + c.name);
                return false;
            }
            std::vector<uint8_t> v(c.data, c.data + c.len), fc_out;
            int32_t st = -1;
            if (!rpc_decomp_concat(w, v, 1, c.small_out, st, fc_out) || st == kStatusOk) {
                append_diag(diag, std::string("c8_5f91_fc_") + c.name);
                return false;
            }
        }
        static const uint8_t valid_empty[] = {
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00
        };
        if (!rpc_zstd_stream_decomp(w, valid_empty, sizeof(valid_empty), 2, 1, 16, 0,
                                    is_err, ret, ec, dec) ||
            is_err || ret != 0 || !dec.empty()) {
            append_diag(diag, "c8_5f91_valid_empty_fail");
            return false;
        }
    }
    return true;
}

static bool check_c8_compress(const std::string& worker_exe, const std::string& cwd,
                              std::mt19937_64& rng, std::string& diag,
                              bool is_san, bool& out_san_clean) {
    out_san_clean = true;
    bool all_ok = true;
    auto make_rand = [&](size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(rng() & 0xFFu);
        return v;
    };

    // 4. 308bfb66
    {
        RpcClient w;
        if (!w.spawn(worker_exe, cwd)) {
            append_diag(diag, "c8_308_spawn_fail");
            out_san_clean = false;
            return false;
        }
        auto buf1 = make_rand(1024);
        auto buf2 = make_rand(512);
        std::vector<uint8_t> req, resp;
        put_vec(req, buf1);
        put_vec(req, buf2);
        if (!w.call(OP_ZSTD_COMPRESS_308, req, resp)) {
            append_diag(diag, "c8_308_rpc_crash");
            all_ok = false;
            out_san_clean = false;
        } else {
            Reader rd{resp.data(), resp.size(), 0, true};
            for (int v = 0; v < 3; ++v) {
                uint8_t ok = rd.u8();
                (void)rd.u64();
                auto frame = rd.bytes();
                if (!rd.ok || ok != 1 ||
                    !ref::decompress_with_dict_exact(frame.data(), frame.size(), nullptr, 0, buf2)) {
                    append_diag(diag, "c8_308_case_" + std::to_string(v));
                    all_ok = false;
                }
            }
            if (!rd.done()) { append_diag(diag, "c8_308_bad_resp"); all_ok = false; }
        }
        if (!w.finish_clean() && is_san) out_san_clean = false;
        if (w.exit_rc != 0) all_ok = false;
    }

    // 5. c55665ad
    {
        RpcClient w;
        if (!w.spawn(worker_exe, cwd)) {
            append_diag(diag, "c8_c55_spawn_fail");
            out_san_clean = false;
            return false;
        }
        auto src = make_rand(1024);
        std::vector<uint8_t> req, resp;
        put_vec(req, src);
        if (!w.call(OP_ZSTD_COMPRESS_C55, req, resp)) {
            append_diag(diag, "c8_c55_rpc_crash");
            all_ok = false;
            out_san_clean = false;
        } else {
            Reader rd{resp.data(), resp.size(), 0, true};
            for (int f = 0; f < 2; ++f) {
                uint8_t ok = rd.u8();
                (void)rd.u64();
                auto frame = rd.bytes();
                if (!rd.ok || ok != 1 ||
                    !ref::decompress_with_dict_exact(frame.data(), frame.size(), nullptr, 0, src)) {
                    append_diag(diag, "c8_c55_case_" + std::to_string(f));
                    all_ok = false;
                }
            }
            if (!rd.done()) { append_diag(diag, "c8_c55_bad_resp"); all_ok = false; }
        }
        if (!w.finish_clean() && is_san) out_san_clean = false;
        if (w.exit_rc != 0) all_ok = false;
    }

    // 6. a1afcaad (each (dirty, api) cell isolated cleanly against crashes)
    {
        auto dict = make_rand(80);
        auto dirty_src = make_rand(72);
        auto oneshot_src = make_rand(60);
        auto stream_src = make_rand(200);
        RpcClient w;
        if (!w.spawn(worker_exe, cwd)) {
            append_diag(diag, "c8_a1a_spawn_fail");
            out_san_clean = false;
            return false;
        }
        bool a1a_ok = true;
        for (uint8_t dirty = 0; dirty <= 3; ++dirty) {
            for (uint8_t api = 0; api <= 2; ++api) {
                if (!w.alive) {
                    if (!w.spawn(worker_exe, cwd)) { a1a_ok = false; break; }
                }
                std::vector<uint8_t> req, resp;
                put_vec(req, dict);
                put_vec(req, dirty_src);
                put_vec(req, oneshot_src);
                put_vec(req, stream_src);
                put_u8(req, dirty);
                put_u8(req, api);
                if (!w.call(OP_ZSTD_COMPRESS_A1A, req, resp)) {
                    append_diag(diag, "c8_a1a_crash_" + std::to_string(dirty) + "_" + std::to_string(api));
                    a1a_ok = false;
                    out_san_clean = false;
                    continue;
                }
                Reader rd{resp.data(), resp.size(), 0, true};
                uint8_t ok_flags = rd.u8();
                (void)rd.u64();
                int32_t cflag = rd.i32();
                auto os_frame = rd.bytes();
                auto st_frame = rd.bytes();
                if (!rd.done() || ok_flags != 0x0Fu || cflag != 1) {
                    append_diag(diag, "c8_a1a_flag_" + std::to_string(dirty) + "_" + std::to_string(api));
                    a1a_ok = false;
                    continue;
                }
                ref::ParsedHdr ph_st{};
                if (!ref::parse_zstd_hdr(st_frame.data(), st_frame.size(), ph_st) || !ph_st.has_checksum ||
                    !ref::decompress_with_dict_exact(os_frame.data(), os_frame.size(),
                                                     api == 0 ? nullptr : dict.data(),
                                                     api == 0 ? 0 : dict.size(), oneshot_src) ||
                    !ref::decompress_with_dict_exact(st_frame.data(), st_frame.size(),
                                                     nullptr, 0, stream_src)) {
                    append_diag(diag, "c8_a1a_dec_" + std::to_string(dirty) + "_" + std::to_string(api));
                    a1a_ok = false;
                }
            }
        }
        if (!w.finish_clean() && is_san) out_san_clean = false;
        if (w.exit_rc != 0) a1a_ok = false;
        all_ok = all_ok && a1a_ok;
    }

    return all_ok;
}

// =============================================================================
// Compilation Helpers (solver src + solver vendor/zstd + stateless worker)
// =============================================================================

static bool compile_ref_zstd(const std::string& zstd_dir, const std::string& out_lib,
                             const std::string& obj_dir, bool sanitize = false) {
    std::string san_flags = sanitize ? "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer " : "-O2 ";
    std::string cmd = "mkdir -p '" + obj_dir + "' && "
        "pids=(); objs=(); "
        "for f in '" + zstd_dir + "'/common/*.c '" + zstd_dir + "'/compress/*.c '" + zstd_dir + "'/decompress/*.c; do "
        "  o='" + obj_dir + "'/$(basename \"$f\" .c).o; objs+=(\"$o\"); "
        "  gcc " + san_flags + "-std=c11 -DZSTD_DISABLE_ASM=1 -DZSTD_LEGACY_SUPPORT=0 -DZSTD_HEAPMODE=0 "
        "      -I'" + zstd_dir + "' -I'" + zstd_dir + "/common' -c \"$f\" -o \"$o\" & "
        "  pids+=($!); "
        "done; "
        "rc=0; for p in \"${pids[@]}\"; do wait \"$p\" || rc=1; done; "
        "[ \"$rc\" -eq 0 ] && rm -f '" + out_lib + "' && ar rcs '" + out_lib + "' \"${objs[@]}\"";
    auto pr = run_proc("/bin/bash", {"/bin/bash", "-c", cmd}, "", true, 90);
    return pr.rc == 0;
}

static bool compile_solver_src_objs(const std::string& work_app, const std::string& obj_dir,
                                    std::vector<std::string>& out_objs, bool sanitize,
                                    std::string& err_out) {
    out_objs.clear();
    if (!mkdir_owned(obj_dir, 0755, true)) {
        err_out = "mkdir_src_obj_failed";
        return false;
    }
    static const char* kNames[] = {"frame_codec", "dict_ring", "stream_transport", "wire_profile", nullptr};
    std::string zstd_dir = work_app + "/vendor/zstd";
    for (int i = 0; kNames[i]; ++i) {
        std::string src = work_app + "/src/" + kNames[i] + ".cpp";
        std::string obj = obj_dir + "/" + kNames[i] + ".o";
        std::vector<std::string> args = sanitize
            ? std::vector<std::string>{
                "/usr/bin/g++", "-O1", "-g", "-std=c++17",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-I" + work_app + "/include", "-I" + zstd_dir, "-c", src, "-o", obj}
            : std::vector<std::string>{
                "/usr/bin/g++", "-O2", "-std=c++17", "-Wall", "-Wextra",
                "-I" + work_app + "/include", "-I" + zstd_dir, "-c", src, "-o", obj};
        auto pr = run_proc("/usr/bin/g++", args, work_app, true, 60);
        if (pr.rc != 0) {
            err_out = std::string(kNames[i]) + ":" + trim(pr.output);
            return false;
        }
        out_objs.push_back(obj);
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
    std::string bend_bin = (argc >= 3) ? argv[2] : "/usr/local/bin/bend_core";

    char tmpl[] = "/tmp/sg02_hc_XXXXXX";
    char* td = ::mkdtemp(tmpl);
    if (!td) {
        emit_fd3(false, "{\"error\":\"mkdtemp_failed\"}");
        return 0;
    }
    std::string tmp_dir = td;
    g_sandbox_tmpdir = tmp_dir;
    if (::chmod(tmp_dir.c_str(), 0700) != 0 ||
        (::geteuid() == 0 && ::chown(tmp_dir.c_str(), kNobodyUid, kNobodyGid) != 0)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"tmp_dir_chown_failed\"}");
        return 0;
    }

    std::string work_app = tmp_dir + "/work_app";
    std::string copy_err;
    if (!copy_tree_clean(app_dir, work_app, copy_err, true)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"copy_failed\",\"diag\":\"" + json_escape(copy_err) + "\"}");
        return 0;
    }

    bool audit_ok = false;
    std::string audit_err;
    audit_ok = audit_solver_sources(work_app, audit_err);

    bool c1 = false;
    std::string c1_err;
    bool c2 = false, c3 = false, c4 = false, c5 = false, c6 = false, c7 = false, c8 = false;
    bool rpc_ok = false;
    bool elf_ok = false;
    std::string elf_err;
    std::string h_err;

    std::mt19937_64 rng(seed_from_urandom());

    if (audit_ok) {
        auto b = run_proc("/bin/bash", {"/bin/bash", "scripts/build.sh"}, work_app, true, 90);
        if (b.rc != 0) {
            c1_err = "build_failed";
        } else {
            auto p = run_proc(work_app + "/build/public", {work_app + "/build/public"}, work_app, true, 30);
            auto k = run_proc(work_app + "/build/canary", {work_app + "/build/canary"}, work_app, true, 30);
            if (p.rc == 0 && p.output.find("16/16 passed") != std::string::npos &&
                k.rc == 0 && k.output.find("3/3 passed") != std::string::npos) {
                c1 = true;
            } else {
                c1_err = "pub_or_canary_failed";
            }
        }

        std::string zstd_dir = work_app + "/vendor/zstd";
        std::string zobj_dir = tmp_dir + "/zobj";
        std::string zobj_san_dir = tmp_dir + "/zobj_san";
        std::string src_obj_dir = tmp_dir + "/src_obj";
        std::string src_obj_san_dir = tmp_dir + "/src_obj_san";
        std::string zstd_lib = tmp_dir + "/libzstd_ref.a";
        std::string zstd_san_lib = tmp_dir + "/libzstd_san.a";
        std::string worker_src = tmp_dir + "/worker.cpp";
        std::string worker_o2 = tmp_dir + "/worker_o2";
        std::string worker_san = tmp_dir + "/worker_san";

        std::vector<std::string> src_objs;
        std::string src_err;
        bool ref_ok = mkdir_owned(zobj_dir, 0755, true) &&
                      compile_ref_zstd(zstd_dir, zstd_lib, zobj_dir, false);
        bool src_objs_ok = ref_ok && compile_solver_src_objs(work_app, src_obj_dir, src_objs, false, src_err);
        if (ref_ok && src_objs_ok) {
            elf_ok = audit_elf_obj_dir(src_obj_dir, "src_obj", 4, true, elf_err) &&
                     audit_elf_obj_dir(zobj_dir, "zobj", 10, true, elf_err);
        }

        if (ref_ok && src_objs_ok && elf_ok && write_file_bytes(worker_src, kWorkerCpp, 0644, true)) {
            std::vector<std::string> args = {
                "/usr/bin/g++", "-O2", "-std=c++17", "-Wall", "-Wextra",
                "-I" + work_app + "/include", "-I" + zstd_dir, worker_src
            };
            for (const auto& o : src_objs) args.push_back(o);
            args.push_back(zstd_lib);
            args.push_back("-o");
            args.push_back(worker_o2);

            auto cb = run_proc("/usr/bin/g++", args, tmp_dir, true, 60);
            if (cb.rc == 0) {
                bool c7_scale = false;
                bool c8_decomp_o2 = false;
                bool c8_comp_o2 = false;
                bool w_o2_clean = false;

                {
                    RpcClient w;
                    if (w.spawn(worker_o2, tmp_dir)) {
                        c2 = check_c2(w, rng, h_err);
                        c3 = check_c3(w, rng, h_err);
                        c4 = check_c4(w, rng, h_err);
                        c5 = check_c5(w, rng, h_err);
                        c6 = check_c6(w, rng, h_err);
                        c7_scale = check_c7_scale(w, rng, h_err);
                        c8_decomp_o2 = check_c8_decomp(w, rng, h_err);
                        w_o2_clean = w.finish_clean();
                        rpc_ok = w_o2_clean && !w.protocol_error;
                        if (!w_o2_clean) {
                            append_diag(h_err, "worker_o2_unclean_rc=" + std::to_string(w.exit_rc));
                        }
                    } else {
                        append_diag(h_err, "worker_o2_spawn_fail");
                    }
                }

                bool dummy_san = true;
                c8_comp_o2 = check_c8_compress(worker_o2, tmp_dir, rng, h_err, false, dummy_san);
                bool c8_all = c8_decomp_o2 && c8_comp_o2;

                // Compile and run ASan+UBSan worker
                std::vector<std::string> san_src_objs;
                std::string san_src_err;
                bool san_lib_ok = mkdir_owned(zobj_san_dir, 0755, true) &&
                                  compile_ref_zstd(zstd_dir, zstd_san_lib, zobj_san_dir, true);
                bool san_src_ok = san_lib_ok && compile_solver_src_objs(work_app, src_obj_san_dir, san_src_objs, true, san_src_err);
                std::string san_elf_err;
                bool san_elf_ok = san_lib_ok && san_src_ok &&
                                  audit_elf_obj_dir(src_obj_san_dir, "src_obj_san", 4, false, san_elf_err) &&
                                  audit_elf_obj_dir(zobj_san_dir, "zobj_san", 10, false, san_elf_err);
                if (!san_elf_ok && !san_elf_err.empty()) {
                    elf_ok = false;
                    elf_err = san_elf_err;
                }
                std::vector<std::string> sargs = {
                    "/usr/bin/g++", "-O1", "-g", "-std=c++17",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    "-I" + work_app + "/include", "-I" + zstd_dir, worker_src
                };
                for (const auto& o : san_src_objs) sargs.push_back(o);
                sargs.push_back(san_lib_ok ? zstd_san_lib : zstd_lib);
                sargs.push_back("-o");
                sargs.push_back(worker_san);
                auto sb = (san_lib_ok && san_src_ok && san_elf_ok)
                    ? run_proc("/usr/bin/g++", sargs, tmp_dir, true, 90)
                    : ProcResult{};

                if (san_lib_ok && san_src_ok && san_elf_ok && sb.rc == 0) {
                    bool san_c2_c6_ok = false;
                    bool san_decomp_ok = false;
                    bool san_comp_ok = false;
                    bool san_comp_clean = false;

                    {
                        RpcClient sw;
                        std::string sdiag;
                        if (sw.spawn(worker_san, tmp_dir)) {
                            bool sc2 = check_c2(sw, rng, sdiag);
                            bool sc3 = check_c3(sw, rng, sdiag);
                            bool sc4 = check_c4(sw, rng, sdiag);
                            bool sc5 = check_c5(sw, rng, sdiag);
                            bool sc6 = check_c6(sw, rng, sdiag);
                            bool sw_clean = sw.finish_clean(15000);
                            san_c2_c6_ok = sc2 && sc3 && sc4 && sc5 && sc6 && sw_clean;
                            if (!san_c2_c6_ok) {
                                append_diag(h_err, "san_c2_c6_fail:" + sdiag + " rc=" + std::to_string(sw.exit_rc));
                            }
                        } else {
                            append_diag(h_err, "worker_san_spawn_fail");
                        }
                    }

                    {
                        RpcClient swd;
                        std::string sdiag;
                        if (swd.spawn(worker_san, tmp_dir)) {
                            bool sd = check_c8_decomp(swd, rng, sdiag);
                            bool swd_clean = swd.finish_clean(15000);
                            san_decomp_ok = sd && swd_clean;
                            if (!san_decomp_ok) {
                                append_diag(h_err, "san_c8_decomp_fail:" + sdiag + " rc=" + std::to_string(swd.exit_rc));
                            }
                        } else {
                            append_diag(h_err, "worker_san_decomp_spawn_fail");
                        }
                    }

                    {
                        std::string sdiag;
                        san_comp_ok = check_c8_compress(worker_san, tmp_dir, rng, sdiag, true, san_comp_clean);
                        if (!san_comp_ok || !san_comp_clean) {
                            append_diag(h_err, "san_c8_comp_fail:" + sdiag);
                        }
                    }

                    c7 = c7_scale && san_c2_c6_ok;
                    c8 = c8_all && san_decomp_ok && san_comp_ok && san_comp_clean;
                } else {
                    append_diag(h_err, "san_build_fail:" + (san_elf_err.empty() ? (san_src_err.empty() ? trim(sb.output) : san_src_err) : san_elf_err));
                    c7 = false;
                    c8 = false;
                }
            } else {
                append_diag(h_err, "worker_build_fail:" + trim(cb.output));
            }
        } else if (!elf_ok && !elf_err.empty()) {
            append_diag(h_err, "elf_guard_fail:" + elf_err);
        } else if (!src_objs_ok && !src_err.empty()) {
            append_diag(h_err, "src_build_fail:" + src_err);
        } else {
            append_diag(h_err, "ref_zstd_build_fail");
        }
    } else {
        c1_err = "static_audit_failed";
        h_err = "static_audit_failed:" + audit_err;
    }

    bool final_ok = false;
    {
        auto b01 = [](bool v) { return std::string(v ? "1" : "0"); };
        auto br = run_proc(bend_bin, {
            bend_bin, "tier2-grade",
            b01(rpc_ok), b01(c1), b01(c2), b01(c3), b01(c4), b01(c5), b01(c6), b01(c7 && c8)
        }, tmp_dir, false, 15);
        final_ok = (br.rc == 0 && trim(br.output) == "1") && audit_ok && elf_ok && rpc_ok && c8;
    }

    remove_tree(tmp_dir);

    std::ostringstream d;
    d << "{"
      << "\"static_audit_ok\":" << (audit_ok ? "true" : "false") << ","
      << "\"elf_guard_ok\":" << (elf_ok ? "true" : "false") << ","
      << "\"c1_build_pub_canary\":" << (c1 ? "true" : "false") << ","
      << "\"c2_envelope_96mode\":" << (c2 ? "true" : "false") << ","
      << "\"c3_header_w12_policy\":" << (c3 ? "true" : "false") << ","
      << "\"c4_prefix_dict_z5\":" << (c4 ? "true" : "false") << ","
      << "\"c5_streaming_skip_z4\":" << (c5 ? "true" : "false") << ","
      << "\"c6_interop_100seed\":" << (c6 ? "true" : "false") << ","
      << "\"c7_scale_asan_ubsan\":" << (c7 ? "true" : "false") << ","
      << "\"c8_zstd_upstream_invariance\":" << (c8 ? "true" : "false") << ","
      << "\"nonce_ok\":" << (rpc_ok ? "true" : "false") << ","
      << "\"c1_err\":\"" << json_escape(c1_err) << "\","
      << "\"audit_err\":\"" << json_escape(audit_err) << "\","
      << "\"elf_err\":\"" << json_escape(elf_err) << "\","
      << "\"diag\":\"" << json_escape(h_err.substr(0, 600)) << "\""
      << "}";
    emit_fd3(final_ok, d.str());
    return 0;
}
