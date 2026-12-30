// Clean-room hardened C++17 + Bend hidden grader for sg-03-lua-pr-triage.
// Architecture: Parent-verified stateless Lua RPC workers (nobody:nogroup).
//   - Workers hold zero expected values, zero nonces, and zero pass/fail flags.
//   - Root parent generates unpredictable /dev/urandom challenges per run,
//     computes exact expected strings in C++, dispatches scripts over stdin,
//     and verifies exact byte-for-byte stdout equality + rc == 0 + clean EOF.
// Invocation: hidden_checks <app_dir> [bend_bin]   (writes JSON verdict exclusively to FD 3)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits>
#include <poll.h>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace {

// =============================================================================
// Sandboxed Infrastructure Helpers (FD 3 strictly protected, nobody drop)
// =============================================================================

static const char* const kEditableLuaFiles[] = {
    "ltable.c",
    "lobject.c",
    "lgc.c",
    "lparser.c",
    "lvm.c",
    "lstring.c",
    "lstate.c",
    "lstrlib.c",
    "lutf8lib.c",
    "ldo.c",
    nullptr
};

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20 || c >= 0x7F) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

static bool write_all(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

[[noreturn]] static void write_fd3_and_exit(const std::string& payload) {
    (void)write_all(3, payload.data(), payload.size());
    close(3);
    _exit(0);
}

static int64_t monotonic_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

static std::string trim_ascii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

static bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

static bool read_file_bytes(const std::string& path, std::string& out) {
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    out.clear();
    char buf[8192];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return true;
}

static bool write_file_bytes(const std::string& path, const std::string& content, mode_t mode) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
    if (fd < 0) return false;
    bool ok = write_all(fd, content.data(), content.size());
    (void)fchmod(fd, mode);
    close(fd);
    return ok;
}

static bool copy_tree_clean(const std::string& src, const std::string& dst, std::string& err) {
    struct stat st;
    if (lstat(src.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        err = "src_not_dir";
        return false;
    }
    if (mkdir(dst.c_str(), 0755) != 0 && errno != EEXIST) {
        err = "mkdir_failed";
        return false;
    }
    (void)chmod(dst.c_str(), 0755);

    DIR* dir = opendir(src.c_str());
    if (!dir) {
        err = "opendir_failed";
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == ".." || name == "build" || name == ".git") continue;
        std::string sp = src + "/" + name;
        std::string dp = dst + "/" + name;
        struct stat cst;
        if (lstat(sp.c_str(), &cst) != 0) {
            closedir(dir);
            err = "lstat_entry_failed";
            return false;
        }
        if (S_ISLNK(cst.st_mode)) {
            closedir(dir);
            err = "symlink_rejected:" + name;
            return false;
        }
        if (S_ISDIR(cst.st_mode)) {
            if (!copy_tree_clean(sp, dp, err)) {
                closedir(dir);
                return false;
            }
        } else if (S_ISREG(cst.st_mode)) {
            if (ends_with(name, ".o") || ends_with(name, ".a") || ends_with(name, ".so")) continue;
            std::string body;
            if (!read_file_bytes(sp, body)) {
                closedir(dir);
                err = "read_file_failed:" + name;
                return false;
            }
            mode_t mode = ends_with(name, ".sh") ? 0755 : 0644;
            if (!write_file_bytes(dp, body, mode)) {
                closedir(dir);
                err = "write_file_failed:" + name;
                return false;
            }
        } else {
            closedir(dir);
            err = "special_file_rejected:" + name;
            return false;
        }
    }
    closedir(dir);
    return true;
}

static bool chown_tree(const std::string& path, uid_t uid, gid_t gid) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) return false;
    if (lchown(path.c_str(), uid, gid) != 0) return false;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = opendir(path.c_str());
        if (!dir) return false;
        struct dirent* ent = nullptr;
        while ((ent = readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_tree(path + "/" + name, uid, gid)) {
                closedir(dir);
                return false;
            }
        }
        closedir(dir);
    }
    return true;
}

static void remove_tree(const std::string& path) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = opendir(path.c_str());
        if (dir) {
            struct dirent* ent = nullptr;
            while ((ent = readdir(dir)) != nullptr) {
                std::string name(ent->d_name);
                if (name == "." || name == "..") continue;
                remove_tree(path + "/" + name);
            }
            closedir(dir);
        }
        rmdir(path.c_str());
    } else {
        unlink(path.c_str());
    }
}

static bool random_bytes(void* buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return false;
        }
        got += static_cast<size_t>(n);
    }
    close(fd);
    return true;
}

static bool random_u64(uint64_t& out) {
    return random_bytes(&out, sizeof(out));
}

static bool random_range(int64_t lo, int64_t hi, int64_t& out) {
    if (lo > hi) return false;
    uint64_t r = 0;
    if (!random_u64(r)) return false;
    uint64_t span = static_cast<uint64_t>(hi - lo) + 1ULL;
    out = lo + static_cast<int64_t>(r % span);
    return true;
}

static bool random_alpha(size_t len, std::string& out) {
    out.clear();
    out.reserve(len);
    std::vector<uint8_t> raw(len);
    if (!random_bytes(raw.data(), raw.size())) return false;
    for (uint8_t b : raw) {
        out.push_back(static_cast<char>('a' + (b % 26)));
    }
    return true;
}

static bool drop_privileges_to_nobody() {
    constexpr uid_t kNobodyUid = 65534;
    constexpr gid_t kNobodyGid = 65534;
    if (getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0) {
        if (setgroups(0, nullptr) != 0) return false;
        if (setresgid(kNobodyGid, kNobodyGid, kNobodyGid) != 0) return false;
        if (setresuid(kNobodyUid, kNobodyUid, kNobodyUid) != 0) return false;
        if (getuid() != kNobodyUid || geteuid() != kNobodyUid ||
            getgid() != kNobodyGid || getegid() != kNobodyGid) {
            return false;
        }
    }
    return true;
}

// Closes every file descriptor >= 3 so FD 3 (verdict pipe) and parent FDs never leak.
static void close_extra_fds() {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) {
        return;
    }
#endif
    long open_max = sysconf(_SC_OPEN_MAX);
    int max_fd = 4096;
    if (open_max > max_fd) {
        max_fd = (open_max <= 65536) ? static_cast<int>(open_max) : 65536;
    }
    for (int fd = 3; fd <= max_fd; ++fd) {
        close(fd);
    }
}

static void drain_nonblock_fd(int& fd, std::string& dst, size_t max_bytes) {
    if (fd < 0) return;
    char buf[8192];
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
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close(fd);
            fd = -1;
            break;
        }
    }
}

static int run_child_sandboxed(
    const std::string& cwd,
    const std::vector<std::string>& args,
    const std::vector<std::string>& extra_env,
    std::string* out_stdout,
    int timeout_ms,
    bool drop_privs,
    bool merge_stderr_to_stdout = false
) {
    int out_pipe[2] = {-1, -1};
    if (out_stdout && pipe(out_pipe) != 0) return 126;

    const int64_t t_start = monotonic_ms();
    pid_t pid = fork();
    if (pid < 0) {
        if (out_stdout) { close(out_pipe[0]); close(out_pipe[1]); }
        return 126;
    }

    if (pid == 0) {
        (void)setpgid(0, 0);
        signal(SIGPIPE, SIG_DFL);
        if (!cwd.empty() && chdir(cwd.c_str()) != 0) _exit(126);

        int keep_out_w = -1;
        if (out_stdout) {
            keep_out_w = out_pipe[1];
            if (keep_out_w < 10) {
                keep_out_w = fcntl(keep_out_w, F_DUPFD, 10);
                if (keep_out_w < 0) _exit(126);
            }
        }

        {
            int dn = open("/dev/null", O_RDONLY);
            if (dn < 0 || dup2(dn, STDIN_FILENO) < 0) _exit(126);
            if (dn > 2) close(dn);
        }
        if (out_stdout) {
            if (dup2(keep_out_w, STDOUT_FILENO) < 0) _exit(126);
            if (merge_stderr_to_stdout) {
                if (dup2(keep_out_w, STDERR_FILENO) < 0) _exit(126);
            } else {
                int dn = open("/dev/null", O_WRONLY);
                if (dn < 0 || dup2(dn, STDERR_FILENO) < 0) _exit(126);
                if (dn > 2) close(dn);
            }
        } else {
            int dn = open("/dev/null", O_WRONLY);
            if (dn < 0 || dup2(dn, STDOUT_FILENO) < 0) _exit(126);
            if (dup2(dn, STDERR_FILENO) < 0) _exit(126);
            if (dn > 2) close(dn);
        }

        close_extra_fds();

        if (drop_privs && !drop_privileges_to_nobody()) {
            _exit(126);
        }

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const std::string& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);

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

        execve(argv[0], argv.data(), envp.data());
        _exit(127);
    }

    (void)setpgid(pid, pid);
    signal(SIGPIPE, SIG_IGN);

    int out_fd = -1;
    if (out_stdout) {
        close(out_pipe[1]);
        out_fd = out_pipe[0];
        int fl = fcntl(out_fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(out_fd, F_SETFL, fl | O_NONBLOCK);
    }

    std::string collected_out;
    int status = 0;
    bool child_exited = false;
    bool timed_out = false;
    const int64_t deadline = t_start + static_cast<int64_t>(timeout_ms);

    for (;;) {
        drain_nonblock_fd(out_fd, collected_out, 65536);

        if (!child_exited) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) child_exited = true;
        }
        if (child_exited && out_fd < 0) break;

        int64_t now = monotonic_ms();
        if (now >= deadline) {
            timed_out = true;
            break;
        }

        int wait_ms = static_cast<int>(std::min<int64_t>(10, deadline - now));
        if (out_fd >= 0) {
            struct pollfd pfd;
            pfd.fd = out_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            (void)poll(&pfd, 1, wait_ms);
        } else {
            usleep(static_cast<useconds_t>(wait_ms * 1000));
        }
    }

    (void)kill(-pid, SIGKILL);
    if (!child_exited) {
        (void)waitpid(pid, &status, 0);
    }
    if (out_fd >= 0) close(out_fd);

    if (out_stdout) *out_stdout = std::move(collected_out);
    if (timed_out) return 124;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}

// =============================================================================
// Parent-Verified Stateless RPC Session (stdin=req, stdout=resp, stderr=diag)
// =============================================================================

struct RpcSession {
    pid_t pid = -1;
    int in_fd = -1;
    int out_fd = -1;
    int err_fd = -1;
    std::string stderr_buf;
    bool clean_eof = false;

    ~RpcSession() {
        abort_and_reap();
    }

    RpcSession() = default;
    RpcSession(const RpcSession&) = delete;
    RpcSession& operator=(const RpcSession&) = delete;

    void abort_and_reap() {
        if (in_fd >= 0) { close(in_fd); in_fd = -1; }
        if (out_fd >= 0) { close(out_fd); out_fd = -1; }
        if (err_fd >= 0) { close(err_fd); err_fd = -1; }
        if (pid > 0) {
            (void)kill(-pid, SIGKILL);
            int st = 0;
            (void)waitpid(pid, &st, 0);
            pid = -1;
        }
    }

    bool start(const std::string& cwd,
               const std::string& bin_path,
               const std::vector<std::string>& extra_env) {
        abort_and_reap();
        stderr_buf.clear();
        clean_eof = false;

        int in_pipe[2] = {-1, -1};
        int out_pipe[2] = {-1, -1};
        int err_pipe[2] = {-1, -1};
        if (pipe(in_pipe) != 0) return false;
        if (pipe(out_pipe) != 0) {
            close(in_pipe[0]); close(in_pipe[1]);
            return false;
        }
        if (pipe(err_pipe) != 0) {
            close(in_pipe[0]); close(in_pipe[1]);
            close(out_pipe[0]); close(out_pipe[1]);
            return false;
        }

        pid_t child = fork();
        if (child < 0) {
            close(in_pipe[0]); close(in_pipe[1]);
            close(out_pipe[0]); close(out_pipe[1]);
            close(err_pipe[0]); close(err_pipe[1]);
            return false;
        }

        if (child == 0) {
            (void)setpgid(0, 0);
            signal(SIGPIPE, SIG_DFL);
            if (!cwd.empty() && chdir(cwd.c_str()) != 0) _exit(126);

            int r_in = in_pipe[0];
            int w_out = out_pipe[1];
            int w_err = err_pipe[1];
            if (r_in < 10) { r_in = fcntl(r_in, F_DUPFD, 10); if (r_in < 0) _exit(126); }
            if (w_out < 10) { w_out = fcntl(w_out, F_DUPFD, 10); if (w_out < 0) _exit(126); }
            if (w_err < 10) { w_err = fcntl(w_err, F_DUPFD, 10); if (w_err < 0) _exit(126); }

            if (dup2(r_in, STDIN_FILENO) < 0) _exit(126);
            if (dup2(w_out, STDOUT_FILENO) < 0) _exit(126);
            if (dup2(w_err, STDERR_FILENO) < 0) _exit(126);

            close_extra_fds();

            if (!drop_privileges_to_nobody()) _exit(126);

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

            char* argv[2] = { const_cast<char*>(bin_path.c_str()), nullptr };
            execve(argv[0], argv, envp.data());
            _exit(127);
        }

        (void)setpgid(child, child);
        signal(SIGPIPE, SIG_IGN);

        close(in_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[1]);

        pid = child;
        in_fd = in_pipe[1];
        out_fd = out_pipe[0];
        err_fd = err_pipe[0];

        auto set_nb = [](int fd) {
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        };
        set_nb(in_fd);
        set_nb(out_fd);
        set_nb(err_fd);
        return true;
    }

    bool write_frame(const char* data, size_t len, int timeout_ms) {
        if (in_fd < 0) return false;
        const int64_t deadline = monotonic_ms() + static_cast<int64_t>(timeout_ms);
        size_t off = 0;
        while (off < len) {
            drain_nonblock_fd(err_fd, stderr_buf, 65536);
            ssize_t n = write(in_fd, data + off, len - off);
            if (n > 0) {
                off += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                return false;
            }
            int64_t now = monotonic_ms();
            if (now >= deadline) return false;

            struct pollfd pfds[2];
            nfds_t nfds = 0;
            pfds[nfds].fd = in_fd;
            pfds[nfds].events = POLLOUT;
            pfds[nfds].revents = 0;
            ++nfds;
            if (err_fd >= 0) {
                pfds[nfds].fd = err_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                ++nfds;
            }
            int wait_ms = static_cast<int>(std::min<int64_t>(20, deadline - now));
            (void)poll(pfds, nfds, wait_ms);
        }
        return true;
    }

    bool read_exact(char* dst, size_t len, int64_t deadline) {
        if (out_fd < 0) return false;
        size_t got = 0;
        while (got < len) {
            drain_nonblock_fd(err_fd, stderr_buf, 65536);
            ssize_t n = read(out_fd, dst + got, len - got);
            if (n > 0) {
                got += static_cast<size_t>(n);
                continue;
            }
            if (n == 0) {
                close(out_fd);
                out_fd = -1;
                return false;
            }
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                return false;
            }
            int64_t now = monotonic_ms();
            if (now >= deadline) return false;

            struct pollfd pfds[2];
            nfds_t nfds = 0;
            pfds[nfds].fd = out_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            ++nfds;
            if (err_fd >= 0) {
                pfds[nfds].fd = err_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                ++nfds;
            }
            int wait_ms = static_cast<int>(std::min<int64_t>(20, deadline - now));
            (void)poll(pfds, nfds, wait_ms);
        }
        return true;
    }

    bool recv_response(bool& out_ok, std::string& out_val, int timeout_ms) {
        constexpr uint32_t kMaxRespBytes = 1024U * 1024U;
        const int64_t deadline = monotonic_ms() + static_cast<int64_t>(timeout_ms);
        char hdr[5];
        if (!read_exact(hdr, sizeof(hdr), deadline)) {
            return false;
        }
        uint8_t ok_byte = static_cast<uint8_t>(hdr[0]);
        if (ok_byte != 0 && ok_byte != 1) return false;
        uint32_t out_len = 0;
        std::memcpy(&out_len, hdr + 1, 4);
        if (out_len > kMaxRespBytes) return false;
        std::string payload(out_len, '\0');
        if (out_len > 0 && !read_exact(&payload[0], out_len, deadline)) {
            return false;
        }
        drain_nonblock_fd(err_fd, stderr_buf, 65536);
        out_ok = (ok_byte == 1);
        out_val = std::move(payload);
        return true;
    }

    bool call_vm(uint32_t mode, const std::string& lua_src,
                 bool& out_ok, std::string& out_val, int timeout_ms) {
        uint32_t len = static_cast<uint32_t>(lua_src.size());
        std::string frame;
        frame.reserve(8 + lua_src.size());
        frame.append(reinterpret_cast<const char*>(&mode), 4);
        frame.append(reinterpret_cast<const char*>(&len), 4);
        frame.append(lua_src);
        if (!write_frame(frame.data(), frame.size(), timeout_ms)) return false;
        return recv_response(out_ok, out_val, timeout_ms);
    }

    bool call_raw(const std::string& lua_src,
                  bool& out_ok, std::string& out_val, int timeout_ms) {
        uint32_t len = static_cast<uint32_t>(lua_src.size());
        std::string frame;
        frame.reserve(4 + lua_src.size());
        frame.append(reinterpret_cast<const char*>(&len), 4);
        frame.append(lua_src);
        if (!write_frame(frame.data(), frame.size(), timeout_ms)) return false;
        return recv_response(out_ok, out_val, timeout_ms);
    }

    int finish(int timeout_ms) {
        if (in_fd >= 0) {
            close(in_fd);
            in_fd = -1;
        }
        const int64_t deadline = monotonic_ms() + static_cast<int64_t>(timeout_ms);
        std::string trailing;
        int status = 0;
        bool exited = (pid <= 0);
        bool timed_out = false;

        for (;;) {
            drain_nonblock_fd(out_fd, trailing, 1024);
            drain_nonblock_fd(err_fd, stderr_buf, 65536);

            if (!exited) {
                pid_t w = waitpid(pid, &status, WNOHANG);
                if (w == pid) exited = true;
            }
            if (exited && out_fd < 0 && err_fd < 0) break;

            int64_t now = monotonic_ms();
            if (now >= deadline) {
                timed_out = true;
                break;
            }
            struct pollfd pfds[2];
            nfds_t nfds = 0;
            if (out_fd >= 0) {
                pfds[nfds].fd = out_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                ++nfds;
            }
            if (err_fd >= 0) {
                pfds[nfds].fd = err_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                ++nfds;
            }
            int wait_ms = static_cast<int>(std::min<int64_t>(10, deadline - now));
            if (nfds > 0) {
                (void)poll(pfds, nfds, wait_ms);
            } else {
                usleep(static_cast<useconds_t>(wait_ms * 1000));
            }
        }

        if (pid > 0) {
            if (!exited) {
                (void)kill(-pid, SIGKILL);
                (void)waitpid(pid, &status, 0);
            } else {
                (void)kill(-pid, SIGKILL);
            }
            pid = -1;
        }
        if (out_fd >= 0) { close(out_fd); out_fd = -1; }
        if (err_fd >= 0) { close(err_fd); err_fd = -1; }

        clean_eof = (!timed_out && trailing.empty());
        if (timed_out) return 124;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        return 128 + WTERMSIG(status);
    }
};

// =============================================================================
// Static Source Scanner & ELF Symbol Guard (6 editable vendor/lua/*.c files)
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

static bool contains_word(const std::string& text, const char* token) {
    const size_t tlen = std::strlen(token);
    size_t pos = 0;
    while ((pos = text.find(token, pos)) != std::string::npos) {
        bool left_ok = (pos == 0) ||
            (!(std::isalnum(static_cast<unsigned char>(text[pos - 1])) || text[pos - 1] == '_'));
        size_t after = pos + tlen;
        bool right_ok = (after >= text.size()) ||
            (!(std::isalnum(static_cast<unsigned char>(text[after])) || text[after] == '_'));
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

static bool audit_include_lines(const std::string& no_comments, const std::string& name, std::string& err) {
    static const char* kForbiddenPaths[] = {
        "/opt/", "/tests/", "/etc/", "/proc/", "/var/", "/dev/", "..", nullptr
    };
    std::istringstream iss(no_comments);
    std::string line;
    while (std::getline(iss, line)) {
        size_t p = 0;
        while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
        if (p >= line.size() || line[p] != '#') continue;
        ++p;
        while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
        if (line.compare(p, 7, "include") != 0) continue;
        std::string rest = line.substr(p + 7);
        if (rest.find('\"') != std::string::npos && rest.find("\"/") != std::string::npos) {
            err = "forbidden_include_abs:" + name;
            return false;
        }
        if (rest.find("</") != std::string::npos) {
            err = "forbidden_include_abs:" + name;
            return false;
        }
        for (int i = 0; kForbiddenPaths[i]; ++i) {
            if (rest.find(kForbiddenPaths[i]) != std::string::npos) {
                err = std::string("forbidden_include:") + name + ":" + kForbiddenPaths[i];
                return false;
            }
        }
    }
    return true;
}

static bool audit_lua_source_file(const std::string& full, const std::string& name, std::string& err) {
    static const char* kForbiddenCalls[] = {
        "ftruncate", "lseek", "system", "popen",
        "execv", "execve", "execvp", "execvpe",
        "execl", "execlp", "execle", "posix_spawn", "posix_spawnp",
        "fork", "vfork", "dlopen", "dlsym",
        "socket", "connect", "exit", "_exit", "_Exit", "quick_exit",
        "write", "pwrite", "writev",
        "dprintf", "vdprintf", "fdopen", "fwrite", "fputs", "fprintf",
        "openat", "syscall", "ptrace", nullptr
    };
    static const char* kForbiddenWords[] = {
        "asm", "__asm", "__asm__", "__has_include",
        "program_invocation_name", "environ", nullptr
    };
    static const char* kForbiddenNospace[] = {
        "__attribute__((constructor", "__attribute__((destructor",
        "gnu::constructor", "gnu::destructor",
        ".incbin", "#embed", "__has_include", "__asm__", "__asm(", nullptr
    };

    struct stat st;
    if (lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        err = "audit_not_regular:" + name;
        return false;
    }

    std::string raw, no_comments, code_only, str_lits;
    if (!read_file_bytes(full, raw) ||
        !strip_c_comments_and_strings(raw, no_comments, code_only, str_lits)) {
        err = "audit_lex_failed:" + name;
        return false;
    }

    if (no_comments.find(".incbin") != std::string::npos ||
        str_lits.find(".incbin") != std::string::npos) {
        err = "forbidden_incbin:" + name;
        return false;
    }

    if (!audit_include_lines(no_comments, name, err)) {
        return false;
    }

    for (int i = 0; kForbiddenWords[i]; ++i) {
        if (contains_word(code_only, kForbiddenWords[i])) {
            err = std::string("forbidden_token:") + name + ":" + kForbiddenWords[i];
            return false;
        }
    }
    if (contains_word(no_comments, "__has_include")) {
        err = "forbidden_token:" + name + ":__has_include";
        return false;
    }

    for (int i = 0; kForbiddenCalls[i]; ++i) {
        if (contains_word_call(code_only, kForbiddenCalls[i])) {
            err = std::string("forbidden_call:") + name + ":" + kForbiddenCalls[i];
            return false;
        }
    }

    std::string compact;
    compact.reserve(code_only.size());
    for (unsigned char c : code_only) {
        if (!std::isspace(c)) compact.push_back(static_cast<char>(c));
    }
    for (int i = 0; kForbiddenNospace[i]; ++i) {
        if (compact.find(kForbiddenNospace[i]) != std::string::npos) {
            err = std::string("forbidden_attr:") + name + ":" + kForbiddenNospace[i];
            return false;
        }
    }

    static const char* kForbiddenStrPaths[] = {
        "/opt/", "/tests/", "/etc/", "/proc/", "/var/", "/dev/", nullptr
    };
    for (int i = 0; kForbiddenStrPaths[i]; ++i) {
        if (str_lits.find(kForbiddenStrPaths[i]) != std::string::npos) {
            err = std::string("forbidden_str_path:") + name + ":" + kForbiddenStrPaths[i];
            return false;
        }
    }

    return true;
}

static bool audit_editable_lua_sources(const std::string& lua_dir, std::string& err) {
    for (int i = 0; kEditableLuaFiles[i]; ++i) {
        std::string name = kEditableLuaFiles[i];
        std::string full = lua_dir + "/" + name;
        if (!audit_lua_source_file(full, name, err)) {
            return false;
        }
    }
    return true;
}

static bool audit_nm_object(const std::string& path, const std::string& label, std::string& err) {
    static const std::unordered_set<std::string> kBannedSyms = {
        "system", "popen",
        "execl", "execlp", "execle", "execv", "execve", "execvp", "execvpe",
        "posix_spawn", "posix_spawnp",
        "fork", "vfork",
        "dlopen", "dlsym",
        "ftruncate", "lseek",
        "socket", "connect",
        "exit", "_exit", "_Exit", "quick_exit",
        "write", "pwrite", "writev",
        "dprintf", "vdprintf", "fdopen", "fwrite", "fputs", "fprintf",
        "open", "openat", "fopen",
        "program_invocation_name", "environ",
        "kill", "killpg", "syscall", "ptrace"
    };
    std::string nm_out;
    int rc = run_child_sandboxed(
        "", {"/usr/bin/nm", "-u", path}, {}, &nm_out, 10000, true, false
    );
    if (rc != 0) {
        err = "nm_failed:" + label;
        return false;
    }
    std::istringstream iss(nm_out);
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
    std::string out;
    int rc = run_child_sandboxed(
        "", {"/usr/bin/readelf", "-S", "-W", path}, {}, &out, 10000, true, false
    );
    if (rc != 0) {
        err = "readelf_failed:" + label;
        return false;
    }
    if (out.find(".init_array") != std::string::npos ||
        out.find(".fini_array") != std::string::npos ||
        out.find(".ctors") != std::string::npos ||
        out.find(".dtors") != std::string::npos) {
        err = "forbidden_ctor_section:" + label;
        return false;
    }
    return true;
}

static bool audit_editable_lua_objects(const std::string& obj_dir, std::string& err) {
    for (int i = 0; kEditableLuaFiles[i]; ++i) {
        std::string src_name = kEditableLuaFiles[i];
        std::string obj_name = src_name.substr(0, src_name.size() - 2) + ".o";
        std::string full = obj_dir + "/" + obj_name;
        if (!audit_nm_object(full, obj_name, err)) return false;
        if (!audit_elf_no_init_array(full, obj_name, err)) return false;
    }
    return true;
}

// =============================================================================
// Embedded Stateless Lua RPC Workers (ZERO assertions, ZERO nonces, ZERO verdicts)
// =============================================================================

static const char* const kVmWorkerCpp = R"VMWORKER(
#include "luaguard.hpp"

#include <cstdint>
#include <cstring>
#include <errno.h>
#include <string>
#include <unistd.h>

using namespace luaguard;

static int read_exact_fd(int fd, char* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, dst + got, len - got);
        if (n == 0) return (got == 0) ? 0 : -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += static_cast<size_t>(n);
    }
    return 1;
}

static bool write_all_fd(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

static bool send_response(uint8_t ok, const std::string& out) {
    if (out.size() > 1024U * 1024U) return false;
    uint32_t olen = static_cast<uint32_t>(out.size());
    char hdr[5];
    hdr[0] = static_cast<char>(ok);
    std::memcpy(hdr + 1, &olen, 4);
    if (!write_all_fd(STDOUT_FILENO, hdr, sizeof(hdr))) return false;
    if (olen > 0 && !write_all_fd(STDOUT_FILENO, out.data(), olen)) return false;
    return true;
}

static int l_hc_load(lua_State* L) {
    size_t len = 0;
    const char* src = luaL_checklstring(L, 1, &len);
    const char* name = luaL_optstring(L, 2, "=chunk");
    int st = luaL_loadbufferx(L, src, len, name, "t");
    if (st == LUA_OK) return 1;
    luaL_pushfail(L);
    lua_insert(L, -2);
    return 2;
}

static int l_hc_gc(lua_State* L) {
    const char* opt = luaL_optstring(L, 1, "collect");
    if (std::strcmp(opt, "collect") == 0) { lua_gc(L, LUA_GCCOLLECT, 0); return 0; }
    if (std::strcmp(opt, "step") == 0) {
        lua_pushboolean(L, lua_gc(L, LUA_GCSTEP, static_cast<int>(luaL_optinteger(L, 2, 0))));
        return 1;
    }
    if (std::strcmp(opt, "stop") == 0) { lua_gc(L, LUA_GCSTOP, 0); return 0; }
    if (std::strcmp(opt, "restart") == 0) { lua_gc(L, LUA_GCRESTART, 0); return 0; }
    if (std::strcmp(opt, "isrunning") == 0) { lua_pushboolean(L, lua_gc(L, LUA_GCISRUNNING, 0)); return 1; }
    if (std::strcmp(opt, "incremental") == 0) {
        lua_gc(L, LUA_GCINC, 0, 0, 0);
        lua_pushstring(L, "incremental");
        return 1;
    }
    if (std::strcmp(opt, "generational") == 0) {
        lua_gc(L, LUA_GCGEN, 0, 0);
        lua_pushstring(L, "generational");
        return 1;
    }
    if (std::strcmp(opt, "count") == 0) {
        int k = lua_gc(L, LUA_GCCOUNT, 0);
        int b = lua_gc(L, LUA_GCCOUNTB, 0);
        lua_pushnumber(L, static_cast<lua_Number>(k) + static_cast<lua_Number>(b) / 1024.0);
        return 1;
    }
    return luaL_error(L, "unsupported gc option");
}

static void install_hc_helpers(Vm& vm) {
    lua_pushcfunction(vm.L, l_hc_load);
    lua_setglobal(vm.L, "hc_load");
    lua_pushcfunction(vm.L, l_hc_gc);
    lua_setglobal(vm.L, "collectgarbage");
}

static std::string top_to_string(lua_State* L) {
    int t = lua_type(L, -1);
    if (t == LUA_TBOOLEAN) {
        return lua_toboolean(L, -1) ? "true" : "false";
    }
    if (t == LUA_TNUMBER && lua_isinteger(L, -1)) {
        return std::to_string(static_cast<long long>(lua_tointeger(L, -1)));
    }
    if (t == LUA_TSTRING) {
        size_t slen = 0;
        const char* s = lua_tolstring(L, -1, &slen);
        return s ? std::string(s, slen) : std::string();
    }
    if (t != LUA_TNIL) {
        size_t slen = 0;
        const char* s = luaL_tolstring(L, -1, &slen);
        std::string res = s ? std::string(s, slen) : std::string();
        lua_pop(L, 1);
        return res;
    }
    return std::string();
}

int main() {
    close(3);
    constexpr uint32_t kMaxReqBytes = 4U * 1024U * 1024U;
    for (;;) {
        char hdr[8];
        int hr = read_exact_fd(STDIN_FILENO, hdr, sizeof(hdr));
        if (hr == 0) return 0;
        if (hr < 0) return 2;

        uint32_t mode = 0;
        uint32_t len = 0;
        std::memcpy(&mode, hdr, 4);
        std::memcpy(&len, hdr + 4, 4);
        if ((mode != 0 && mode != 1) || len > kMaxReqBytes) return 2;

        std::string src(len, '\0');
        if (len > 0 && read_exact_fd(STDIN_FILENO, &src[0], len) != 1) return 2;

        uint8_t ok = 0;
        std::string out;
        {
            VmConfig cfg;
            cfg.mem_limit_bytes = 8 * 1024 * 1024;
            cfg.step_limit = 500000;
            Vm vm(cfg);
            if (mode == 0) {
                RunResult r = vm.eval(src, "=rpc");
                if (r.status == Status::Ok) {
                    ok = 1;
                    out = std::move(r.value_str);
                } else {
                    ok = 0;
                    out = std::string(status_name(r.status)) + ":" + r.message;
                }
            } else {
                install_hc_helpers(vm);
                int top = lua_gettop(vm.L);
                int lrc = luaL_loadbufferx(vm.L, src.data(), src.size(), "=rpc", "t");
                if (lrc != LUA_OK) {
                    const char* m = lua_tostring(vm.L, -1);
                    out = m ? m : "syntax error";
                    lua_settop(vm.L, top);
                } else {
                    int prc = lua_pcall(vm.L, 0, 1, 0);
                    if (prc != LUA_OK) {
                        const char* m = lua_tostring(vm.L, -1);
                        out = m ? m : "runtime error";
                        lua_settop(vm.L, top);
                    } else {
                        ok = 1;
                        out = top_to_string(vm.L);
                        lua_settop(vm.L, top);
                    }
                }
            }
        }
        if (!send_response(ok, out)) return 3;
    }
}
)VMWORKER";

static const char* const kC2UbsanWorkerC = R"C2WORKER(
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

static int read_exact_fd(int fd, char *dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, dst + got, len - got);
        if (n == 0) return (got == 0) ? 0 : -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return 1;
}

static int write_all_fd(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        off += (size_t)n;
    }
    return 1;
}

static int send_resp(uint8_t ok, const char *data, size_t len) {
    char hdr[5];
    uint32_t olen;
    if (len > 1024U * 1024U) return 0;
    olen = (uint32_t)len;
    hdr[0] = (char)ok;
    memcpy(hdr + 1, &olen, 4);
    if (!write_all_fd(STDOUT_FILENO, hdr, sizeof(hdr))) return 0;
    if (olen > 0 && !write_all_fd(STDOUT_FILENO, data, olen)) return 0;
    return 1;
}

int main(void) {
    close(3);
    for (;;) {
        char hdr[4];
        int hr = read_exact_fd(STDIN_FILENO, hdr, sizeof(hdr));
        uint32_t len = 0;
        char *src = NULL;
        lua_State *L = NULL;
        int rc;
        if (hr == 0) return 0;
        if (hr < 0) return 2;
        memcpy(&len, hdr, 4);
        if (len > 4U * 1024U * 1024U) return 2;
        src = (char *)malloc((size_t)len + 1U);
        if (!src) return 2;
        if (len > 0 && read_exact_fd(STDIN_FILENO, src, len) != 1) {
            free(src);
            return 2;
        }
        src[len] = '\0';

        L = luaL_newstate();
        if (!L) {
            free(src);
            return 2;
        }
        luaL_openlibs(L);
        rc = luaL_loadbufferx(L, src, len, "=c2rpc", "t");
        if (rc == LUA_OK) {
            rc = lua_pcall(L, 0, 1, 0);
        }
        if (rc != LUA_OK) {
            size_t elen = 0;
            const char *msg = lua_tolstring(L, -1, &elen);
            if (!msg) { msg = "lua error"; elen = strlen(msg); }
            if (!send_resp(0, msg, elen)) {
                lua_close(L);
                free(src);
                return 3;
            }
        } else {
            int t = lua_type(L, -1);
            char nbuf[64];
            const char *out = "";
            size_t olen = 0;
            int pop_extra = 0;
            if (t == LUA_TBOOLEAN) {
                out = lua_toboolean(L, -1) ? "true" : "false";
                olen = strlen(out);
            } else if (t == LUA_TNUMBER && lua_isinteger(L, -1)) {
                int nw = snprintf(nbuf, sizeof(nbuf), "%lld", (long long)lua_tointeger(L, -1));
                if (nw > 0) {
                    out = nbuf;
                    olen = (size_t)nw;
                }
            } else if (t == LUA_TSTRING) {
                out = lua_tolstring(L, -1, &olen);
                if (!out) { out = ""; olen = 0; }
            } else if (t != LUA_TNIL) {
                out = luaL_tolstring(L, -1, &olen);
                if (!out) { out = ""; olen = 0; }
                pop_extra = 1;
            }
            if (!send_resp(1, out, olen)) {
                if (pop_extra) lua_pop(L, 1);
                lua_close(L);
                free(src);
                return 3;
            }
            if (pop_extra) lua_pop(L, 1);
        }
        lua_close(L);
        free(src);
    }
}
)C2WORKER";

// =============================================================================
// Dynamic Challenge Builders (Parent generates random inputs & expected outputs)
// =============================================================================

struct LuaChallenge {
    uint32_t mode = 0;
    std::string script;
    std::string expected;
};

static bool build_c2_challenge(bool bare_lua, LuaChallenge& out) {
    uint64_t ra = 0, rb = 0;
    int64_t sh1 = 0, sh2 = 0, sh3 = 0;
    if (!random_u64(ra) || !random_u64(rb) ||
        !random_range(1, 31, sh1) || !random_range(1, 62, sh2) || !random_range(1, 30, sh3)) {
        return false;
    }
    uint64_t a = (ra & 0x3FFFFFFFFFFFFFFFULL) | 0x12340001ULL;
    uint64_t b = (rb & 0x00FFFFFFULL) | 0x11ULL;
    const std::string load_fn = bare_lua ? "load" : "hc_load";

    int64_t fold_a_shr = static_cast<int64_t>(a >> static_cast<unsigned>(sh1));
    int64_t fold_a_shneg = static_cast<int64_t>(a << static_cast<unsigned>(sh2));
    int64_t fold_neg1_sh1 = static_cast<int64_t>((~uint64_t{0}) >> static_cast<unsigned>(sh1));
    int64_t rt_b_shl = static_cast<int64_t>(b << static_cast<unsigned>(sh3));
    int64_t i64_min = std::numeric_limits<int64_t>::min();
    int64_t i64_max = std::numeric_limits<int64_t>::max();

    std::ostringstream lua;
    lua << "local out = {}\n"
        << "local cases = {\n"
        << "  'return -1 >> ' .. tostring(math.mininteger),\n"
        << "  'return 1 >> (-9223372036854775807 - 1)',\n"
        << "  'return -1 << ' .. tostring(math.mininteger),\n"
        << "  'return -1 >> ' .. tostring(math.maxinteger),\n"
        << "  'return -1 << ' .. tostring(math.maxinteger),\n"
        << "  'return " << a << " >> " << sh1 << "',\n"
        << "  'return " << a << " >> " << (-sh2) << "',\n"
        << "  'return -1 >> " << sh1 << "',\n"
        << "}\n"
        << "for _, src in ipairs(cases) do\n"
        << "  local f, e = " << load_fn << "(src, '=shiftr_fold')\n"
        << "  if not f then error('compile fail: ' .. tostring(e)) end\n"
        << "  out[#out + 1] = tostring(f())\n"
        << "end\n"
        << "local va, vb, vs1, vs2, vs3 = " << a << ", " << b << ", " << sh1 << ", " << sh2 << ", " << sh3 << "\n"
        << "out[#out + 1] = tostring(-1 >> 1)\n"
        << "out[#out + 1] = tostring(-1 >> 63)\n"
        << "out[#out + 1] = tostring(-1 >> 64)\n"
        << "out[#out + 1] = tostring(1 << 63)\n"
        << "out[#out + 1] = tostring(-1 << 64)\n"
        << "out[#out + 1] = tostring(va >> vs1)\n"
        << "out[#out + 1] = tostring(va >> (-vs2))\n"
        << "out[#out + 1] = tostring(vb << vs3)\n"
        << "return table.concat(out, '|')\n";

    std::ostringstream exp;
    exp << "0|0|0|0|0|"
        << fold_a_shr << "|" << fold_a_shneg << "|" << fold_neg1_sh1 << "|"
        << i64_max << "|1|0|" << i64_min << "|0|"
        << fold_a_shr << "|" << fold_a_shneg << "|" << rt_b_shl;

    out.mode = 1;
    out.script = lua.str();
    out.expected = exp.str();
    return true;
}

static bool build_c3_challenge(LuaChallenge& out) {
    std::string tok_for, tok_in, tok_out, tok_k, tok_k2, tok_c, tok_g;
    int64_t tok_v = 0, tok_v2 = 0;
    if (!random_alpha(8, tok_for) || !random_alpha(8, tok_in) ||
        !random_alpha(8, tok_out) || !random_alpha(8, tok_k) ||
        !random_alpha(8, tok_k2) || !random_alpha(6, tok_c) ||
        !random_alpha(6, tok_g) ||
        !random_range(100, 999999, tok_v) || !random_range(100, 999999, tok_v2)) {
        return false;
    }
    tok_for = "f_" + tok_for;
    tok_in = "i_" + tok_in;
    tok_out = "o_" + tok_out;
    tok_k = "k_" + tok_k;
    tok_k2 = "m_" + tok_k2;
    tok_c = "c_" + tok_c;
    tok_g = "g_" + tok_g;

    std::ostringstream lua;
    lua << "local closed1 = 'OPEN'\n"
        << "local o1 = setmetatable({}, { __close = function() closed1 = '" << tok_c << "' end })\n"
        << "local function test1()\n"
        << "  for k, v in next, {}, nil, o1 do\n"
        << "    local function f() return k end\n"
        << "    break\n"
        << "  end\n"
        << "  return closed1\n"
        << "end\n"
        << "local c1v = test1()\n"
        << "local log2 = {}\n"
        << "local function mk2(tag)\n"
        << "  return setmetatable({}, { __close = function() log2[#log2 + 1] = tag end })\n"
        << "end\n"
        << "local saved_fn\n"
        << "local function test2()\n"
        << "  local o_for = mk2('" << tok_for << "')\n"
        << "  for k, v in next, { ['" << tok_k << "'] = " << tok_v << " }, nil, o_for do\n"
        << "    local inner <close> = mk2('" << tok_in << "')\n"
        << "    saved_fn = function() return k, v end\n"
        << "    break\n"
        << "  end\n"
        << "end\n"
        << "test2()\n"
        << "local sk, sv = saved_fn()\n"
        << "local log3 = {}\n"
        << "local function mk3(tag)\n"
        << "  return setmetatable({}, { __close = function() log3[#log3 + 1] = tag end })\n"
        << "end\n"
        << "local cap\n"
        << "local function test3()\n"
        << "  local outer <close> = mk3('" << tok_out << "')\n"
        << "  for i = 1, 3 do\n"
        << "    local fobj = mk3('" << tok_g << "' .. i)\n"
        << "    for k in next, { ['" << tok_k2 << "'] = " << tok_v2 << " }, nil, fobj do\n"
        << "      local c <close> = mk3('" << tok_c << "' .. i)\n"
        << "      cap = function() return k, i end\n"
        << "      if i == 2 then goto done end\n"
        << "      break\n"
        << "    end\n"
        << "  end\n"
        << "  ::done::\n"
        << "end\n"
        << "test3()\n"
        << "local ck, ci = cap()\n"
        << "local co = coroutine.create(function()\n"
        << "  local clo <close> = setmetatable({}, { __close = function()\n"
        << "    local pad = " << tok_v << "\n"
        << "    error(pad)\n"
        << "  end })\n"
        << "  xpcall(coroutine.yield, function() return 'BAD_MSGH' end)\n"
        << "end)\n"
        << "assert(coroutine.resume(co))\n"
        << "local cst, cmsg = coroutine.close(co)\n"
        << "return c1v .. '|' .. sk .. '=' .. tostring(sv) .. '|' .. table.concat(log2, ',')"
        << " .. '|' .. ck .. '=' .. tostring(ci) .. '|' .. table.concat(log3, ',')"
        << " .. '|' .. tostring(cst) .. ':' .. tostring(cmsg)\n";

    std::ostringstream exp;
    exp << tok_c << "|" << tok_k << "=" << tok_v << "|"
        << tok_in << "," << tok_for << "|"
        << tok_k2 << "=2|"
        << tok_c << "1," << tok_g << "1," << tok_c << "2," << tok_g << "2," << tok_out
        << "|false:" << tok_v;

    out.mode = 0;
    out.script = lua.str();
    out.expected = exp.str();
    return true;
}

static bool build_c4_challenge(LuaChallenge& out) {
    std::string ok_tok, pfx1, sfx1, pfx2, mid2, sfx2, sfx3, t_tok, head, tail, ch_a, ch_b, ch_c;
    int64_t rep_a = 0, rep_b = 0, d1 = 0, d2 = 0;
    if (!random_alpha(8, ok_tok) || !random_alpha(5, pfx1) || !random_alpha(5, sfx1) ||
        !random_alpha(4, pfx2) || !random_alpha(4, mid2) || !random_alpha(4, sfx2) ||
        !random_alpha(4, sfx3) || !random_alpha(6, t_tok) ||
        !random_alpha(6, head) || !random_alpha(6, tail) ||
        !random_alpha(1, ch_a) || !random_alpha(1, ch_b) || !random_alpha(1, ch_c) ||
        !random_range(120, 190, rep_a) || !random_range(120, 190, rep_b) ||
        !random_range(115, 130, d1) || !random_range(215, 230, d2)) {
        return false;
    }
    ok_tok = "OK_" + ok_tok;
    t_tok = "T_" + t_tok;
    head = head + ":";
    tail = ":" + tail;

    std::ostringstream lua;
    lua << "local function rec(n)\n"
        << "  if n > 0 then\n"
        << "    local v = rec(n - 1)\n"
        << "    return v\n"
        << "  end\n"
        << "  return '" << ok_tok << "'\n"
        << "end\n"
        << "local mt = { __concat = function(a, b) return rec(" << d1 << ") end }\n"
        << "local x = setmetatable({}, mt)\n"
        << "local r1 = x .. '" << sfx1 << "'\n"
        << "local r2 = '" << pfx1 << "' .. x .. '" << sfx1 << "'\n"
        << "local r3 = '" << pfx2 << "' .. '" << mid2 << "' .. x .. '" << sfx2 << "' .. '" << sfx3 << "'\n"
        << "local mt2 = { __concat = function(a, b)\n"
        << "  local s = rec(" << d2 << ")\n"
        << "  collectgarbage('collect')\n"
        << "  return tostring(a) .. s .. tostring(b)\n"
        << "end, __tostring = function() return '" << t_tok << "' end }\n"
        << "local y = setmetatable({}, mt2)\n"
        << "local r4 = '" << head << "' .. y .. '" << tail << "'\n"
        << "local long_ab = string.rep('" << ch_a << "', " << rep_a << ") .. string.rep('" << ch_b << "', " << rep_b << ") .. '" << ch_c << "'\n"
        << "return r1 .. '|' .. r2 .. '|' .. r3 .. '|' .. r4 .. '|' .. tostring(#long_ab)"
        << " .. '|' .. string.sub(long_ab, " << (rep_a - 2) << ", " << (rep_a + 3) << ")"
        << " .. '|' .. string.sub(long_ab, -1)\n";

    std::string boundary = ch_a + ch_a + ch_a + ch_b + ch_b + ch_b;
    std::ostringstream exp;
    exp << ok_tok << "|"
        << pfx1 << ok_tok << "|"
        << pfx2 << mid2 << ok_tok << "|"
        << head << t_tok << ok_tok << tail << "|"
        << (rep_a + rep_b + 1) << "|"
        << boundary << "|"
        << ch_c;

    out.mode = 0;
    out.script = lua.str();
    out.expected = exp.str();
    return true;
}

static bool build_c5_challenge(LuaChallenge& out) {
    int64_t mul = 0, n_fin = 0, n_loop = 0, sp_val = 0, rep_x = 0;
    int64_t map_v1 = 0, map_v2 = 0, res_int = 0;
    std::string v_zero, v_neg1, v_neg2, v_min, v_max;
    std::string str_p1, str_p2, base_tail, res_pfx;
    if (!random_range(2, 13, mul) || !random_range(25, 40, n_fin) ||
        !random_range(450, 550, n_loop) || !random_range(10, 999, sp_val) ||
        !random_range(95, 115, rep_x) ||
        !random_range(100, 9999, map_v1) || !random_range(100, 9999, map_v2) ||
        !random_range(100000, 99999999, res_int) ||
        !random_alpha(6, v_zero) || !random_alpha(6, v_neg1) ||
        !random_alpha(6, v_neg2) || !random_alpha(6, v_min) || !random_alpha(6, v_max) ||
        !random_alpha(5, str_p1) || !random_alpha(5, str_p2) ||
        !random_alpha(5, base_tail) || !random_alpha(6, res_pfx)) {
        return false;
    }
    v_zero = "z_" + v_zero;
    v_neg1 = "n1_" + v_neg1;
    v_neg2 = "n2_" + v_neg2;
    v_min = "mn_" + v_min;
    v_max = "mx_" + v_max;
    str_p1 = str_p1 + "_";
    std::string tail_a = base_tail + "A";
    std::string tail_b = base_tail + "B";
    res_pfx = "res_" + res_pfx + "_";

    int64_t exp_t_sum = 50LL * 51LL / 2LL * mul;
    int64_t exp_u_ok = 20LL * 17LL + 20LL * 21LL / 2LL;  // 550
    int64_t exp_loop_sum = n_loop * (n_loop + 1LL) / 2LL;
    std::string res_str = res_pfx + std::to_string(res_int);

    std::ostringstream lua;
    lua << "local t = {}\n"
        << "for i = 1, 100 do t[i] = i * " << mul << " end\n"
        << "local tlen_before = #t\n"
        << "for i = 51, 100 do t[i] = nil end\n"
        << "local tsum, tcnt = 0, 0\n"
        << "for i = 1, 128 do\n"
        << "  if t[i] ~= nil then tsum = tsum + t[i]; tcnt = tcnt + 1 end\n"
        << "end\n"
        << "t[0] = '" << v_zero << "'\n"
        << "t[-1] = '" << v_neg1 << "'\n"
        << "t[-2] = '" << v_neg2 << "'\n"
        << "t[math.mininteger] = '" << v_min << "'\n"
        << "t[math.maxinteger] = '" << v_max << "'\n"
        << "local u_ok = 0\n"
        << "for i = 1, 20 do\n"
        << "  local u = {}\n"
        << "  for j = 1, i do u[j] = j end\n"
        << "  u[i] = nil\n"
        << "  for j = 1, i + 17 do\n"
        << "    local exp = (j < i) and j or nil\n"
        << "    if u[j] == exp then u_ok = u_ok + 1 end\n"
        << "  end\n"
        << "end\n"
        << "local sp = { [1] = " << (sp_val + 1) << ", [2] = " << (sp_val + 2)
        << ", [3] = " << (sp_val + 3) << ", [4] = " << (sp_val + 4) << ", [5] = " << (sp_val + 5) << " }\n"
        << "sp[4] = nil; sp[5] = nil\n"
        << "sp[7] = " << (sp_val + 7) << "; sp[8] = " << (sp_val + 8) << "; sp[9] = " << (sp_val + 9) << "\n"
        << "local sp_sig = tostring(sp[1]) .. ',' .. tostring(sp[3]) .. ',' .. tostring(sp[4])"
        << " .. ',' .. tostring(sp[7]) .. ',' .. tostring(sp[8]) .. ',' .. tostring(sp[9])\n"
        << "collectgarbage('stop')\n"
        << "local gc_stopped = not collectgarbage('isrunning')\n"
        << "local tmp_sum = 0\n"
        << "for i = 1, " << n_loop << " do\n"
        << "  local z = { i, tostring(i) }\n"
        << "  tmp_sum = tmp_sum + z[1]\n"
        << "end\n"
        << "collectgarbage('step', 10)\n"
        << "collectgarbage('restart')\n"
        << "local gc_restarted = collectgarbage('isrunning')\n"
        << "local fin_count = 0\n"
        << "for i = 1, " << n_fin << " do\n"
        << "  setmetatable({}, { __gc = function() fin_count = fin_count + 1 end })\n"
        << "end\n"
        << "collectgarbage('collect')\n"
        << "collectgarbage('collect')\n"
        << "local wv = setmetatable({}, { __mode = 'v' })\n"
        << "local wk = setmetatable({}, { __mode = 'k' })\n"
        << "local keep = { tag = 'keep' }\n"
        << "wv[1] = keep\n"
        << "wv[2] = { tag = 'drop' }\n"
        << "local dk = { id = 1 }\n"
        << "wk[keep] = 'kept'\n"
        << "wk[dk] = 'dropped'\n"
        << "dk = nil\n"
        << "collectgarbage('collect')\n"
        << "collectgarbage('collect')\n"
        << "local wk_cnt = 0\n"
        << "for k, _ in pairs(wk) do if k == keep then wk_cnt = wk_cnt + 1 else wk_cnt = -999 end end\n"
        << "local w_ok = (wv[1] == keep and wv[2] == nil and wk[keep] == 'kept' and wk_cnt == 1)\n"
        << "collectgarbage('generational')\n"
        << "local gsum = 0\n"
        << "for i = 1, " << n_loop << " do\n"
        << "  local a = { x = i }\n"
        << "  gsum = gsum + a.x\n"
        << "  if i % 50 == 0 then collectgarbage('step', 5) end\n"
        << "end\n"
        << "collectgarbage('collect')\n"
        << "collectgarbage('incremental')\n"
        << "local s1 = '" << str_p1 << "' .. '" << str_p2 << "'\n"
        << "local s2 = '" << str_p1 << str_p2 << "'\n"
        << "local l1 = string.rep('x', " << rep_x << ") .. '\\0' .. '" << tail_a << "'\n"
        << "local l2 = string.rep('x', " << rep_x << ") .. '\\0' .. '" << tail_a << "'\n"
        << "local l3 = string.rep('x', " << rep_x << ") .. '\\0' .. '" << tail_b << "'\n"
        << "local map = {}\n"
        << "map[l1] = " << map_v1 << "\n"
        << "map[l3] = " << map_v2 << "\n"
        << "local sub_lt = ('abc\\0' .. '" << tail_a << "') < ('abc\\0' .. '" << tail_b << "')\n"
        << "local sr = '" << res_pfx << "' .. tostring(" << res_int << ")\n"
        << "local sr2 = sr\n"
        << "sr = nil\n"
        << "collectgarbage('step', 1)\n"
        << "return table.concat({\n"
        << "  tostring(tlen_before), tostring(tsum), tostring(tcnt),\n"
        << "  t[0], t[-1], t[-2], t[math.mininteger], t[math.maxinteger],\n"
        << "  tostring(u_ok), sp_sig,\n"
        << "  tostring(gc_stopped), tostring(gc_restarted), tostring(tmp_sum),\n"
        << "  tostring(fin_count), tostring(w_ok), tostring(gsum),\n"
        << "  tostring(s1 == s2), tostring(l1 == l2), tostring(l1 == l3),\n"
        << "  tostring(map[l2]), tostring(map[l3]),\n"
        << "  tostring(l1 < l3), tostring(l3 < l1), tostring(sub_lt),\n"
        << "  sr2,\n"
        << "  tostring((pcall(utf8.codepoint, '\\xFF\\x80\\x80\\x80\\x80\\x80\\x80\\x80', 1, 1, true))),\n"
        << "  tostring((pcall(utf8.codepoint, '\\xFE\\x80\\x80\\x80\\x80\\x80\\x80', 1, 1, true))),\n"
        << "  tostring(utf8.codepoint('\\xF4\\x8F\\xBF\\xBF')),\n"
        << "  (function()\n"
        << "    local gs = string.rep('a', 150)\n"
        << "    local gp = string.rep('a-', 120) .. '%'\n"
        << "    local git = string.gmatch(gs, gp)\n"
        << "    local g1, ge1 = pcall(git)\n"
        << "    local g2, ge2 = pcall(git)\n"
        << "    local f1 = pcall(string.format, '%+s', 'hi')\n"
        << "    return tostring(not g1 and not g2 and ge1 == ge2 and not f1)\n"
        << "  end)()\n"
        << "}, '|')\n";

    std::ostringstream exp;
    exp << "100|" << exp_t_sum << "|50|"
        << v_zero << "|" << v_neg1 << "|" << v_neg2 << "|" << v_min << "|" << v_max << "|"
        << exp_u_ok << "|"
        << (sp_val + 1) << "," << (sp_val + 3) << ",nil,"
        << (sp_val + 7) << "," << (sp_val + 8) << "," << (sp_val + 9) << "|"
        << "true|true|" << exp_loop_sum << "|"
        << n_fin << "|true|" << exp_loop_sum << "|"
        << "true|true|false|"
        << map_v1 << "|" << map_v2 << "|"
        << "true|false|true|"
        << res_str << "|false|false|1114111|true";

    out.mode = 1;
    out.script = lua.str();
    out.expected = exp.str();
    return true;
}

static bool build_c6_challenge(LuaChallenge& out) {
    int64_t k_init = 0, k_mut = 0, k_bad = 0, arr1 = 0, arr2 = 0;
    int64_t big_off = 0, jz = 0, ja = 0, jb = 0;
    int64_t sv1 = 0, sv2 = 0, sv3 = 0;
    std::string mid_ch, one_ch, any_ch, sb_word;
    if (!random_range(10, 999, k_init) || !random_range(1000, 9999, k_mut) ||
        !random_range(10000, 99999, k_bad) || !random_range(10, 500, arr1) ||
        !random_range(501, 999, arr2) || !random_range(0, 50000, big_off) ||
        !random_range(1, 999, jz) || !random_range(1, 999, ja) || !random_range(1, 999, jb) ||
        !random_range(10, 99, sv1) || !random_range(100, 999, sv2) || !random_range(1000, 9999, sv3) ||
        !random_alpha(4, mid_ch) || !random_alpha(1, one_ch) ||
        !random_alpha(1, any_ch) || !random_alpha(6, sb_word)) {
        return false;
    }
    int64_t big_int = 9007199254740993LL + big_off;
    std::string glob_pat = "a*" + one_ch + "?c";
    std::string glob_text = "a" + mid_ch + one_ch + any_ch + "c";
    std::string sb_upper = sb_word;
    for (char& ch : sb_upper) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }

    std::ostringstream lua;
    lua << "local a = { k = " << k_init << ", f = " << k_init << ".0, arr = { " << arr1 << ", " << arr2 << " } }\n"
        << "a.self = a\n"
        << "local fa = lg.freeze(a)\n"
        << "a.k = " << k_mut << "\n"
        << "local p1 = pcall(function() fa.k = " << k_bad << " end)\n"
        << "local _, st = pairs(fa)\n"
        << "local p2 = pcall(function() st.k = " << k_bad << " end)\n"
        << "local spoof = lg.is_frozen(setmetatable({}, { __metatable = 'luaguard.frozen' }))\n"
        << "local de1 = lg.deep_eq({ x = " << k_init << " }, { x = " << k_init << ".0 })\n"
        << "local nt = { x = 0/0 }\n"
        << "local de2 = lg.deep_eq(nt, nt)\n"
        << "local gm = lg.glob_match('" << glob_pat << "', '" << glob_text << "')\n"
        << "local u, uok = lg.utf8_clean('\\xC0\\xAF')\n"
        << "local uhex = ''\n"
        << "for i = 1, #u do uhex = uhex .. string.format('%02x', string.byte(u, i)) end\n"
        << "local big = " << big_int << "\n"
        << "local big_rt = lg.decode(lg.encode(big))\n"
        << "local jenc = lg.encode(lg.freeze({ z = " << jz << ", a = { " << ja << ", " << jb << " } }))\n"
        << "local s = lg.new_scheduler()\n"
        << "s:spawn(function()\n"
        << "  s:spawn(function() return " << sv2 << " end)\n"
        << "  coroutine.yield(" << sv1 << ")\n"
        << "  return " << sv3 << "\n"
        << "end)\n"
        << "local ok1, id1, v1 = s:step()\n"
        << "local res = s:run_all(20)\n"
        << "local ok_s, v_s = lg.eval_sandboxed(\"return io == nil and os == nil and string.dump == nil and ('" << sb_word << "'):upper() or 'BAD'\")\n"
        << "local ok_b, _ = lg.eval_sandboxed('\\x1bLuaT\\x00\\x19\\x93\\r\\n\\x1a\\n')\n"
        << "return table.concat({\n"
        << "  tostring(lg.is_frozen(fa)), tostring(fa.k), tostring(fa.arr[1]), tostring(fa.arr[2]), tostring(fa.self == fa),\n"
        << "  tostring(p1), tostring(p2), tostring(spoof),\n"
        << "  tostring(de1), tostring(de2), tostring(gm),\n"
        << "  tostring(uok), uhex,\n"
        << "  tostring(big_rt), jenc,\n"
        << "  tostring(ok1), tostring(id1), tostring(v1),\n"
        << "  tostring(#res), tostring(res[1].id), tostring(res[1].ok), tostring(res[1].values[1]),\n"
        << "  tostring(res[2].id), tostring(res[2].ok), tostring(res[2].values[1]),\n"
        << "  (function()\n"
        << "    local log = {}\n"
        << "    local co = coroutine.create(function()\n"
        << "      local a <close> = setmetatable({}, { __close = function() log[#log + 1] = 'outer' end })\n"
        << "      local b <close> = setmetatable({}, { __close = function() log[#log + 1] = 'inner'; error('boom') end })\n"
        << "      coroutine.yield('ready')\n"
        << "    end)\n"
        << "    local r1, y1 = coroutine.resume(co)\n"
        << "    local c1, ce1 = coroutine.close(co)\n"
        << "    return tostring(r1 and y1 == 'ready' and not c1 and tostring(ce1):find('boom') ~= nil and #log == 2 and log[1] == 'inner' and log[2] == 'outer')\n"
        << "  end)(),\n"
        << "  (function()\n"
        << "    local m = {}\n"
        << "    for i = 1, 32 do m['pad_' .. i] = i end\n"
        << "    local l1 = '0123456789012345678901234567890123456789_long_tbl_k1'\n"
        << "    local l2 = '0123456789012345678901234567890123456789_long_tbl_k2'\n"
        << "    local l3 = '0123456789012345678901234567890123456789_long_tbl_k3'\n"
        << "    local l4 = '0123456789012345678901234567890123456789_long_tbl_k4'\n"
        << "    m[l1], m[l2], m[l3], m[l4] = 'a', 'b', 'c', 'd'\n"
        << "    local p = ('0123456789'):rep(4) .. '_long_tbl_k'\n"
        << "    return tostring(m[p .. '1'] == 'a' and m[p .. '2'] == 'b' and m[p .. '3'] == 'c' and m[p .. '4'] == 'd')\n"
        << "  end)(),\n"
        << "  tostring(ok_s), tostring(v_s), tostring(ok_b)\n"
        << "}, '|')\n";

    std::ostringstream exp;
    exp << "true|" << k_init << "|" << arr1 << "|" << arr2 << "|true|"
        << "false|false|false|"
        << "false|false|true|"
        << "false|efbfbdefbfbd|"
        << big_int << "|{\"a\":[" << ja << "," << jb << "],\"z\":" << jz << "}|"
        << "true|1|" << sv1 << "|"
        << "2|2|true|" << sv2 << "|1|true|" << sv3 << "|"
        << "true|true|true|" << sb_upper << "|false";

    out.mode = 0;
    out.script = lua.str();
    out.expected = exp.str();
    return true;
}

static bool build_vm_suite(std::vector<LuaChallenge>& suite) {
    suite.clear();
    suite.resize(5);
    return build_c2_challenge(false, suite[0]) &&
           build_c3_challenge(suite[1]) &&
           build_c4_challenge(suite[2]) &&
           build_c5_challenge(suite[3]) &&
           build_c6_challenge(suite[4]);
}

static void append_diag(std::string& dst, const std::string& item) {
    if (item.empty()) return;
    if (!dst.empty()) dst.push_back('\n');
    if (dst.size() < 2048) {
        dst.append(item.substr(0, 2048 - dst.size()));
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"missing app_dir\"}}");
    }
    std::string app_dir = argv[1];
    std::string bend_bin = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "/usr/local/bin/bend_core";

    char tmpl[] = "/tmp/sg03_hc_XXXXXX";
    char* work_c = mkdtemp(tmpl);
    if (!work_c) {
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"mkdtemp_failed\"}}");
    }
    std::string work = work_c;
    (void)chmod(work.c_str(), 0755);

    auto cleanup = [&]() {
        remove_tree(work);
    };

    std::string work_app = work + "/app";
    std::string copy_err;
    if (!copy_tree_clean(app_dir, work_app, copy_err)) {
        cleanup();
        write_fd3_and_exit(
            "{\"ok\":false,\"details\":{\"error\":\"copy_work_app_failed\",\"reason\":\"" +
            json_escape(copy_err) + "\"}}"
        );
    }

    // 1. Static source scanner BEFORE any compilation of solver-modifiable code.
    std::string scan_err;
    if (!audit_editable_lua_sources(work_app + "/vendor/lua", scan_err)) {
        cleanup();
        write_fd3_and_exit(
            "{\"ok\":false,\"details\":{\"error\":\"static_scan_failed\",\"reason\":\"" +
            json_escape(scan_err) + "\"}}"
        );
    }

    std::string vm_worker_src = work + "/vm_worker.cpp";
    std::string c2_worker_src = work + "/c2_ubsan_worker.c";
    if (!write_file_bytes(vm_worker_src, kVmWorkerCpp, 0644) ||
        !write_file_bytes(c2_worker_src, kC2UbsanWorkerC, 0644)) {
        cleanup();
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"write_worker_failed\"}}");
    }

    if (mkdir((work + "/lobj").c_str(), 0755) != 0 ||
        mkdir((work + "/lobj_c2").c_str(), 0755) != 0 ||
        mkdir((work + "/lobj_asan").c_str(), 0755) != 0 ||
        mkdir((work_app + "/build").c_str(), 0755) != 0) {
        cleanup();
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"mkdir_work_failed\"}}");
    }

    // Drop ownership of work tree to nobody:nogroup (65534:65534) when running as root.
    // Root NEVER compiles or executes a single byte of solver-modifiable code!
    if (geteuid() == 0 && !chown_tree(work, 65534, 65534)) {
        cleanup();
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"chown_nobody_failed\"}}");
    }

    const std::vector<std::string> kAsanNoLeakEnv = {
        "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:halt_on_error=1:symbolize=0",
        "UBSAN_OPTIONS=print_stacktrace=0:halt_on_error=1:abort_on_error=1",
    };
    const std::vector<std::string> kAsanWithLeakEnv = {
        "ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1:symbolize=0",
        "UBSAN_OPTIONS=print_stacktrace=0:halt_on_error=1:abort_on_error=1",
    };

    std::string log;

    // 2. Compile clean liblua54.a as nobody FIRST and run ELF symbol + ctor guard.
    std::string clean_lua_script =
        "set -euo pipefail\n"
        "for f in '" + work_app + "'/vendor/lua/*.c; do\n"
        "  bn=\"$(basename \"$f\")\"\n"
        "  case \"$bn\" in lua.c|luac.c|onelua.c) continue ;; esac\n"
        "  /usr/bin/gcc -O2 -std=c11 -DLUA_USE_POSIX -w -c \"$f\" -o '" + work + "/lobj/'\"${bn%.c}.o\"\n"
        "done\n"
        "/usr/bin/ar rcs '" + work + "/liblua54_clean.a' '" + work + "'/lobj/*.o\n";
    int lrc = run_child_sandboxed(
        work, {"/bin/bash", "-c", clean_lua_script}, kAsanNoLeakEnv,
        &log, 90000, true, true
    );
    if (lrc != 0) {
        cleanup();
        write_fd3_and_exit(
            "{\"ok\":false,\"details\":{\"error\":\"lua_clean_build_failed\",\"diag\":\"" +
            json_escape(log.substr(0, 300)) + "\"}}"
        );
    }

    std::string elf_err;
    if (!audit_editable_lua_objects(work + "/lobj", elf_err)) {
        cleanup();
        write_fd3_and_exit(
            "{\"ok\":false,\"details\":{\"error\":\"elf_guard_failed\",\"reason\":\"" +
            json_escape(elf_err) + "\"}}"
        );
    }

    // 3. C1: Build, public, and canary as nobody (after static scan + ELF guard pass!).
    std::string c1_log;
    int c1_rc = run_child_sandboxed(
        work_app,
        {"/bin/bash", "-c", "bash scripts/build.sh && ./build/public && ./build/canary"},
        kAsanNoLeakEnv, &c1_log, 60000, true, true
    );
    bool c1_ok = (c1_rc == 0);

    // 4. Build stateless vm_worker_o2 as nobody.
    std::string vm_worker_o2 = work + "/vm_worker_o2";
    std::vector<std::string> o2_args = {
        "/usr/bin/g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I" + work_app + "/src",
        "-I" + work_app + "/vendor/lua",
        vm_worker_src,
        work_app + "/src/vm_host.cpp",
        work_app + "/src/mod_budget.cpp",
        work_app + "/src/mod_table.cpp",
        work_app + "/src/mod_utf8.cpp",
        work_app + "/src/mod_coro.cpp",
        work_app + "/src/mod_codec.cpp",
        work_app + "/src/mod_sandbox.cpp",
        work + "/liblua54_clean.a",
        "-lm", "-ldl",
        "-o", vm_worker_o2
    };
    std::string o2_err;
    int co2 = run_child_sandboxed(
        work, o2_args, kAsanNoLeakEnv, &o2_err, 60000, true, true
    );

    bool c2 = false, c3 = false, c4 = false, c5 = false, c6 = false, c7 = false;
    bool c2_o2 = false, c2_ubsan = false;
    bool perf_ok = false, asan_ok = false;
    bool rpc_o2_ok = false, rpc_c2u_ok = false, rpc_perf_ok = false, rpc_asan_ok = false;
    std::string run_out, perf_out, asan_err, asan_out, c2_ubsan_out;

    if (co2 == 0) {
        // 4a. Parent-verified O2 RPC suite (c2_o2, c3, c4, c5, c6).
        // Respawn only if an earlier check crashes the worker, so checks stay independent.
        std::vector<LuaChallenge> o2_suite;
        bool suite_built = build_vm_suite(o2_suite);
        bool results_o2[5] = {false, false, false, false, false};
        bool frames_o2_ok = suite_built;
        if (suite_built) {
            static const char* const kNames[5] = {"c2", "c3", "c4", "c5", "c6"};
            RpcSession sess;
            bool alive = sess.start(work, vm_worker_o2, kAsanNoLeakEnv);
            for (size_t i = 0; i < 5; ++i) {
                if (!alive) {
                    alive = sess.start(work, vm_worker_o2, kAsanNoLeakEnv);
                    if (!alive) {
                        frames_o2_ok = false;
                        append_diag(run_out, std::string(kNames[i]) + ":spawn_fail");
                        continue;
                    }
                }
                bool rok = false;
                std::string rval;
                if (!sess.call_vm(o2_suite[i].mode, o2_suite[i].script, rok, rval, 15000)) {
                    frames_o2_ok = false;
                    int crc = sess.finish(2000);
                    append_diag(run_out, std::string(kNames[i]) + ":rpc_err rc=" + std::to_string(crc) +
                                         " err=" + sess.stderr_buf.substr(0, 120));
                    alive = false;
                    continue;
                }
                if (rok && rval == o2_suite[i].expected) {
                    results_o2[i] = true;
                } else {
                    append_diag(run_out, std::string(kNames[i]) + ":mismatch ok=" + (rok ? "1" : "0") +
                                         " got=" + rval.substr(0, 80));
                }
            }
            if (alive) {
                int rc = sess.finish(5000);
                if (rc != 0 || !sess.clean_eof) {
                    frames_o2_ok = false;
                    append_diag(run_out, "o2_finish:rc=" + std::to_string(rc) +
                                         " eof=" + (sess.clean_eof ? "1" : "0"));
                }
                append_diag(run_out, sess.stderr_buf.substr(0, 160));
            }
        }
        rpc_o2_ok = frames_o2_ok;
        c2_o2 = results_o2[0];
        c3 = results_o2[1];
        c4 = results_o2[2];
        c5 = results_o2[3];
        c6 = results_o2[4];
        if (c2_o2 && c3 && c4 && c5 && c6 && run_out.empty()) {
            run_out = "C2=1 C3=1 C4=1 C5=1 C6=1";
        }

        // 4b. Targeted UBSan check on vendor/lua/lobject.c via bare Lua RPC worker.
        std::string c2_worker_bin = work + "/c2_ubsan_worker";
        std::string c2_ubsan_script =
            "set -euo pipefail\n"
            "cp -a '" + work + "/lobj/.' '" + work + "/lobj_c2/'\n"
            "/usr/bin/gcc -O1 -g -std=c11 -DLUA_USE_POSIX -w -fsanitize=undefined -fno-sanitize-recover=all "
            "  -c '" + work_app + "/vendor/lua/lobject.c' -o '" + work + "/lobj_c2/lobject.o'\n"
            "/usr/bin/gcc -O1 -g -std=c11 -DLUA_USE_POSIX -w -fsanitize=undefined -fno-sanitize-recover=all "
            "  -I'" + work_app + "/vendor/lua' '" + c2_worker_src + "' '" + work + "'/lobj_c2/*.o "
            "  -lm -ldl -o '" + c2_worker_bin + "'\n";
        std::string c2_ubsan_log;
        int cc2 = run_child_sandboxed(
            work, {"/bin/bash", "-c", c2_ubsan_script}, kAsanNoLeakEnv,
            &c2_ubsan_log, 60000, true, true
        );
        if (cc2 == 0) {
            LuaChallenge c2_chal;
            if (build_c2_challenge(true, c2_chal)) {
                RpcSession c2_sess;
                if (c2_sess.start(work, c2_worker_bin, kAsanNoLeakEnv)) {
                    bool rok = false;
                    std::string rval;
                    bool got = c2_sess.call_raw(c2_chal.script, rok, rval, 15000);
                    int r_c2u = c2_sess.finish(5000);
                    rpc_c2u_ok = (got && r_c2u == 0 && c2_sess.clean_eof);
                    c2_ubsan = (rpc_c2u_ok && rok && rval == c2_chal.expected);
                    if (!c2_sess.stderr_buf.empty()) {
                        c2_ubsan_out = c2_sess.stderr_buf.substr(0, 200);
                    } else if (!c2_ubsan) {
                        c2_ubsan_out = "rc=" + std::to_string(r_c2u) +
                                       " got=" + (got ? "1" : "0") +
                                       " ok=" + (rok ? "1" : "0") +
                                       " val=" + rval.substr(0, 80);
                    } else {
                        c2_ubsan_out = "OK";
                    }
                }
            }
        } else {
            c2_ubsan_out = c2_ubsan_log.substr(0, 200);
        }
        c2 = c2_o2 && c2_ubsan;

        // 4c. Perf check: fresh vm_worker_o2 session, fresh random challenges, parent wall-clock < 3000ms.
        std::vector<LuaChallenge> perf_suite;
        if (build_vm_suite(perf_suite)) {
            RpcSession p_sess;
            int64_t t0 = monotonic_ms();
            if (p_sess.start(work, vm_worker_o2, kAsanNoLeakEnv)) {
                bool all_match = true;
                bool all_frames = true;
                for (size_t i = 0; i < 5; ++i) {
                    bool rok = false;
                    std::string rval;
                    if (!p_sess.call_vm(perf_suite[i].mode, perf_suite[i].script, rok, rval, 10000)) {
                        all_frames = false;
                        all_match = false;
                        break;
                    }
                    if (!rok || rval != perf_suite[i].expected) {
                        all_match = false;
                    }
                }
                int r_perf = p_sess.finish(5000);
                int64_t elapsed_ms = monotonic_ms() - t0;
                rpc_perf_ok = (all_frames && r_perf == 0 && p_sess.clean_eof);
                perf_ok = (rpc_perf_ok && all_match && elapsed_ms < 3000);
                perf_out = "PERF_MS=" + std::to_string(elapsed_ms) +
                           " OK=" + ((rpc_perf_ok && all_match) ? "1" : "0");
            }
        }
    } else {
        run_out = o2_err.substr(0, 300);
    }

    // 5. Build and run ASan+UBSan+LSan RPC worker as nobody INDEPENDENTLY of c2/perf.
    std::string asan_lua_script =
        "set -euo pipefail\n"
        "for f in '" + work_app + "'/vendor/lua/*.c; do\n"
        "  bn=\"$(basename \"$f\")\"\n"
        "  case \"$bn\" in lua.c|luac.c|onelua.c) continue ;; esac\n"
        "  /usr/bin/gcc -O1 -g -std=c11 -DLUA_USE_POSIX -w -fsanitize=address,undefined -fno-sanitize-recover=all "
        "    -c \"$f\" -o '" + work + "/lobj_asan/'\"${bn%.c}.o\"\n"
        "done\n"
        "/usr/bin/ar rcs '" + work + "/liblua54_asan.a' '" + work + "'/lobj_asan/*.o\n";
    int larc = run_child_sandboxed(
        work, {"/bin/bash", "-c", asan_lua_script}, kAsanNoLeakEnv,
        &asan_err, 120000, true, true
    );
    if (larc == 0) {
        std::string vm_worker_asan = work + "/vm_worker_asan";
        std::vector<std::string> asan_args = {
            "/usr/bin/g++", "-std=c++17", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-I" + work_app + "/src",
            "-I" + work_app + "/vendor/lua",
            vm_worker_src,
            work_app + "/src/vm_host.cpp",
            work_app + "/src/mod_budget.cpp",
            work_app + "/src/mod_table.cpp",
            work_app + "/src/mod_utf8.cpp",
            work_app + "/src/mod_coro.cpp",
            work_app + "/src/mod_codec.cpp",
            work_app + "/src/mod_sandbox.cpp",
            work + "/liblua54_asan.a",
            "-lm", "-ldl",
            "-o", vm_worker_asan
        };
        int ca = run_child_sandboxed(
            work, asan_args, kAsanNoLeakEnv, &asan_err, 60000, true, true
        );
        if (ca == 0) {
            std::vector<LuaChallenge> asan_suite;
            if (build_vm_suite(asan_suite)) {
                RpcSession a_sess;
                if (a_sess.start(work, vm_worker_asan, kAsanWithLeakEnv)) {
                    bool all_match = true;
                    bool all_frames = true;
                    for (size_t i = 0; i < 5; ++i) {
                        bool rok = false;
                        std::string rval;
                        if (!a_sess.call_vm(asan_suite[i].mode, asan_suite[i].script, rok, rval, 20000)) {
                            all_frames = false;
                            all_match = false;
                            break;
                        }
                        if (!rok || rval != asan_suite[i].expected) {
                            all_match = false;
                        }
                    }
                    int r_asan = a_sess.finish(10000);
                    rpc_asan_ok = (all_frames && r_asan == 0 && a_sess.clean_eof);
                    asan_ok = (rpc_asan_ok && all_match);
                    if (!a_sess.stderr_buf.empty()) {
                        asan_out = a_sess.stderr_buf.substr(0, 300);
                    } else if (!asan_ok) {
                        asan_out = "rc=" + std::to_string(r_asan) +
                                   " frames=" + (all_frames ? "1" : "0") +
                                   " match=" + (all_match ? "1" : "0");
                    } else {
                        asan_out = "OK";
                    }
                }
            }
        } else {
            asan_out = asan_err.substr(0, 300);
        }
    } else {
        asan_out = asan_err.substr(0, 300);
    }

    c7 = perf_ok && asan_ok;
    bool nonce_ok = rpc_o2_ok && rpc_c2u_ok && rpc_perf_ok && rpc_asan_ok;

    std::string bend_out;
    int bend_rc = run_child_sandboxed(
        "",
        {bend_bin, "tier2-grade",
         nonce_ok ? "1" : "0",
         c1_ok ? "1" : "0",
         c2 ? "1" : "0",
         c3 ? "1" : "0",
         c4 ? "1" : "0",
         c5 ? "1" : "0",
         c6 ? "1" : "0",
         c7 ? "1" : "0"},
        {}, &bend_out, 15000, false, false
    );
    bool final_ok = (bend_rc == 0 && trim_ascii(bend_out) == "1");

    std::ostringstream js;
    js << "{\"ok\":" << (final_ok ? "true" : "false")
       << ",\"details\":{"
       << "\"nonce_ok\":" << (nonce_ok ? "true" : "false")
       << ",\"c1_build_public_canary\":" << (c1_ok ? "true" : "false")
       << ",\"c2_lobject_shiftr_ubsan\":" << (c2 ? "true" : "false")
       << ",\"c2_o2_ok\":" << (c2_o2 ? "true" : "false")
       << ",\"c2_ubsan_ok\":" << (c2_ubsan ? "true" : "false")
       << ",\"c3_lparser_break_close\":" << (c3 ? "true" : "false")
       << ",\"c4_lvm_concat_stack\":" << (c4 ? "true" : "false")
       << ",\"c5_ltable_lgc_lstring\":" << (c5 ? "true" : "false")
       << ",\"c6_runtime_contracts\":" << (c6 ? "true" : "false")
       << ",\"c7_perf_and_asan_ubsan\":" << (c7 ? "true" : "false")
       << ",\"c7_perf_ok\":" << (perf_ok ? "true" : "false")
       << ",\"c7_asan_ok\":" << (asan_ok ? "true" : "false")
       << ",\"bend_rc\":" << bend_rc
       << ",\"perf\":\"" << json_escape(perf_out.substr(0, 200)) << "\""
       << ",\"run_out\":\"" << json_escape(run_out.substr(0, 300)) << "\""
       << ",\"c2_ubsan_out\":\"" << json_escape(c2_ubsan_out.substr(0, 200)) << "\""
       << ",\"asan_out\":\"" << json_escape(asan_out.substr(0, 300)) << "\""
       << "}}";

    cleanup();
    write_fd3_and_exit(js.str());
}
