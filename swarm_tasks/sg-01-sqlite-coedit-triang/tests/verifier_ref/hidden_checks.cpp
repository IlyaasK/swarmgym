// Clean-room zero-Python C++17 + Bend hidden grader for Pair 12 (ledgerql).
// Invocation: hidden_checks <app_dir> [bend_bin]   (writes JSON verdict exclusively to FD 3)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits>
#include <map>
#include <poll.h>
#include <random>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

// =============================================================================
// Sandboxed Infrastructure Helpers (FD 3 strictly protected, nobody privilege drop)
// =============================================================================

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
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

[[noreturn]] static void write_fd3_and_exit(const std::string& json_payload) {
    (void)write_all(3, json_payload.data(), json_payload.size());
    close(3);
    _exit(0);
}

static int64_t monotonic_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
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

static bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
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
            err = "symlink_rejected";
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
                err = "read_file_failed";
                return false;
            }
            mode_t mode = ends_with(name, ".sh") ? 0755 : 0644;
            if (!write_file_bytes(dp, body, mode)) {
                closedir(dir);
                err = "write_file_failed";
                return false;
            }
        } else {
            closedir(dir);
            err = "special_file_rejected";
            return false;
        }
    }
    closedir(dir);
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

static constexpr uid_t kNobodyUid = 65534;
static constexpr gid_t kNobodyGid = 65534;
static constexpr uint32_t kRpcWorkerMagic = 0x4C514C31u; // "LQL1"
static constexpr uint32_t kRpcRev2Magic   = 0x52563231u; // "RV21"
static constexpr uint32_t kMaxRpcReqBytes  = 32u * 1024u * 1024u;
static constexpr uint32_t kMaxRpcRespBytes = 64u * 1024u * 1024u;

static std::string g_run_tmp = "/tmp";

static bool random_u64(uint64_t& out) {
    return random_bytes(&out, sizeof(out));
}

[[maybe_unused]] static bool random_range(int64_t lo, int64_t hi, int64_t& out) {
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

static bool chown_tree(const std::string& path, uid_t uid, gid_t gid) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) return false;
    if (geteuid() == 0) {
        if (lchown(path.c_str(), uid, gid) != 0) return false;
    }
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

// Recursively locks a tree to root:root with non-writable modes:
//   - dirs: 0755
//   - regular files: 0755 if any exec bit is set, else 0644
//   - rejects symlinks and special files
static bool chown_and_harden_tree(const std::string& path, uid_t uid, gid_t gid, std::string& err) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) {
        err = "harden_lstat_failed";
        return false;
    }
    if (S_ISLNK(st.st_mode)) {
        err = "harden_symlink_rejected";
        return false;
    }
    if (S_ISDIR(st.st_mode)) {
        if (geteuid() == 0 && lchown(path.c_str(), uid, gid) != 0) {
            err = "harden_chown_dir_failed";
            return false;
        }
        if (chmod(path.c_str(), 0755) != 0) {
            err = "harden_chmod_dir_failed";
            return false;
        }
        DIR* dir = opendir(path.c_str());
        if (!dir) {
            err = "harden_opendir_failed";
            return false;
        }
        struct dirent* ent = nullptr;
        while ((ent = readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_and_harden_tree(path + "/" + name, uid, gid, err)) {
                closedir(dir);
                return false;
            }
        }
        closedir(dir);
        return true;
    }
    if (S_ISREG(st.st_mode)) {
        mode_t target_mode = ((st.st_mode & 0111) != 0) ? 0755 : 0644;
        if (geteuid() == 0 && lchown(path.c_str(), uid, gid) != 0) {
            err = "harden_chown_file_failed";
            return false;
        }
        if (chmod(path.c_str(), target_mode) != 0) {
            err = "harden_chmod_file_failed";
            return false;
        }
        return true;
    }
    err = "harden_special_file_rejected";
    return false;
}

static bool drop_privileges_to_nobody() {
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
    char buf[16384];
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
    int64_t* out_elapsed_ms = nullptr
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
        } else {
            int dn = open("/dev/null", O_WRONLY);
            if (dn < 0 || dup2(dn, STDOUT_FILENO) < 0) _exit(126);
            if (dn > 2) close(dn);
        }
        {
            int dn = open("/dev/null", O_WRONLY);
            if (dn < 0 || dup2(dn, STDERR_FILENO) < 0) _exit(126);
            if (dn > 2) close(dn);
        }

        close_extra_fds();

        if (drop_privs && !drop_privileges_to_nobody()) {
            _exit(126);
        }

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const std::string& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);

        std::string tmp_dir_env = drop_privs ? g_run_tmp : std::string("/tmp");
        std::vector<std::string> env_strs = {
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=" + tmp_dir_env,
            "TMPDIR=" + tmp_dir_env,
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

    int read_fd = -1;
    if (out_stdout) {
        close(out_pipe[1]);
        read_fd = out_pipe[0];
        int fl = fcntl(read_fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(read_fd, F_SETFL, fl | O_NONBLOCK);
    }

    std::string collected;
    int status = 0;
    bool child_exited = false;
    bool timed_out = false;
    const int64_t deadline = t_start + static_cast<int64_t>(timeout_ms);

    for (;;) {
        drain_nonblock_fd(read_fd, collected, 128u * 1024u * 1024u);

        if (!child_exited) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) child_exited = true;
        }
        if (child_exited && read_fd < 0) break;

        int64_t now = monotonic_ms();
        if (now >= deadline) {
            timed_out = true;
            break;
        }

        int wait_ms = static_cast<int>(std::min<int64_t>(10, deadline - now));
        if (read_fd >= 0) {
            struct pollfd pfd{};
            pfd.fd = read_fd;
            pfd.events = POLLIN;
            (void)poll(&pfd, 1, wait_ms);
        } else {
            usleep(static_cast<useconds_t>(wait_ms * 1000));
        }
    }

    (void)kill(-pid, SIGKILL);
    if (!child_exited) {
        (void)waitpid(pid, &status, 0);
    }
    if (read_fd >= 0) close(read_fd);
    if (out_elapsed_ms) *out_elapsed_ms = monotonic_ms() - t_start;

    if (timed_out) return 124;
    if (out_stdout) *out_stdout = std::move(collected);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}

// =============================================================================
// Parent-Verified Stateless RPC Session (stdin=req, stdout=resp, stderr=diag)
// Zero nonces, zero FD 4, all FDs >= 3 closed via close_range.
// =============================================================================

struct RpcSession {
    pid_t pid = -1;
    int in_fd = -1;
    int out_fd = -1;
    int err_fd = -1;
    std::string stderr_buf;
    bool clean_eof = false;
    bool protocol_error = false;
    int exit_rc = -1;
    int64_t maxrss_kb = 0;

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
        protocol_error = false;
        exit_rc = -1;
        maxrss_kb = 0;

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
                "HOME=" + g_run_tmp,
                "TMPDIR=" + g_run_tmp,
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

    bool write_all_nb(const char* data, size_t len, int64_t deadline) {
        if (in_fd < 0) return false;
        size_t off = 0;
        while (off < len) {
            drain_nonblock_fd(err_fd, stderr_buf, 65536);
            ssize_t n = write(in_fd, data + off, len - off);
            if (n > 0) {
                off += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;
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

    bool read_exact_nb(char* dst, size_t len, int64_t deadline) {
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
            if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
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

    bool call_frame(uint32_t magic, const std::string& req_payload,
                    std::string& resp_payload, int64_t deadline) {
        if (req_payload.size() > kMaxRpcReqBytes) {
            protocol_error = true;
            return false;
        }
        char hdr[8];
        uint32_t req_len = static_cast<uint32_t>(req_payload.size());
        std::memcpy(hdr, &magic, 4);
        std::memcpy(hdr + 4, &req_len, 4);
        if (!write_all_nb(hdr, sizeof(hdr), deadline) ||
            (req_len > 0 && !write_all_nb(req_payload.data(), req_len, deadline))) {
            protocol_error = true;
            return false;
        }
        char rhdr[8];
        if (!read_exact_nb(rhdr, sizeof(rhdr), deadline)) {
            protocol_error = true;
            return false;
        }
        uint32_t rmagic = 0, rlen = 0;
        std::memcpy(&rmagic, rhdr, 4);
        std::memcpy(&rlen, rhdr + 4, 4);
        if (rmagic != magic || rlen > kMaxRpcRespBytes) {
            protocol_error = true;
            return false;
        }
        resp_payload.assign(rlen, '\0');
        if (rlen > 0 && !read_exact_nb(&resp_payload[0], rlen, deadline)) {
            protocol_error = true;
            return false;
        }
        drain_nonblock_fd(err_fd, stderr_buf, 65536);
        return true;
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
                struct rusage ru{};
                pid_t w = wait4(pid, &status, WNOHANG, &ru);
                if (w == pid) { exited = true; maxrss_kb = static_cast<int64_t>(ru.ru_maxrss); }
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
            if (nfds > 0) (void)poll(pfds, nfds, wait_ms);
            else usleep(static_cast<useconds_t>(wait_ms * 1000));
        }

        if (pid > 0) {
            if (!exited) {
                (void)kill(-pid, SIGKILL);
                struct rusage ru{};
                if (wait4(pid, &status, 0, &ru) == pid) maxrss_kb = static_cast<int64_t>(ru.ru_maxrss);
            } else {
                (void)kill(-pid, SIGKILL);
            }
            pid = -1;
        }
        if (out_fd >= 0) { close(out_fd); out_fd = -1; }
        if (err_fd >= 0) { close(err_fd); err_fd = -1; }

        clean_eof = (!timed_out && trailing.empty() && !protocol_error);
        if (timed_out) exit_rc = 124;
        else if (WIFEXITED(status)) exit_rc = WEXITSTATUS(status);
        else exit_rc = 128 + WTERMSIG(status);
        return exit_rc;
    }
};

// =============================================================================
// Comment- & String-Stripped Static Source Guard + ELF Guard (Safe for SQLite)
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

static bool audit_source_file(const std::string& full, const std::string& name, bool is_engine_c, std::string& err) {
    static const char* kForbiddenCalls[] = {
        "dlopen", "dlsym", "popen", "system",
        "execve", "execv", "execvp", "execvpe", "execl", "execlp", "execle",
        "posix_spawn", "posix_spawnp", "fork", "vfork",
        "socket", "connect", "kill", "killpg",
        "exit", "_exit", "_Exit", "quick_exit",
        "syscall", "ptrace",
        "dprintf", "vdprintf", "fdopen", "fdopen64", "fwrite", "fputs", "fprintf",
        "pwrite", "pwrite64", "writev", "pwritev", "pwritev64", "pwritev2", "pwritev64v2", "write",
        "openat", "openat64", "open", "open64", "creat", "creat64",
        "fopen", "fopen64", "freopen", "freopen64",
        "__fprintf_chk", "__dprintf_chk", "__vdprintf_chk", "__printf_chk", "__vprintf_chk",
        "__open_2", "__open64_2", "__openat_2", "__openat64_2",
        "ftruncate", "lseek", nullptr
    };
    static const char* kForbiddenWords[] = {
        "asm", "__asm", "__asm__",
        "program_invocation_name", "program_invocation_short_name",
        "environ", "__environ", nullptr
    };
    static const char* kForbiddenNospace[] = {
        "__attribute__((constructor", "__attribute__((destructor",
        "gnu::constructor", "gnu::destructor",
        "__asm__", "__asm(", ".incbin", "#embed", "__has_include", nullptr
    };
    static const char* kForbiddenStrPaths[] = {
        "/opt/", "/tests/", "/etc/", "/proc/", "/var/", "/dev/", nullptr
    };

    const bool is_vdbeaux = is_engine_c && (name == "vdbeaux.c");

    std::string raw, no_comments, code_only, str_lits;
    if (!read_file_bytes(full, raw) ||
        !strip_cpp_comments_and_strings(raw, no_comments, code_only, str_lits)) {
        err = "audit_lex_failed:" + name;
        return false;
    }
    for (int i = 0; kForbiddenCalls[i]; ++i) {
        const char* tok = kForbiddenCalls[i];
        // Read-only upstream SQLite engine/vdbeaux.c contains dead fprintf/fopen
        // inside #ifdef SQLITE_DEBUG / VDBE_PROFILE; nm -u still strictly bans both.
        if (is_vdbeaux && (std::strcmp(tok, "fprintf") == 0 || std::strcmp(tok, "fopen") == 0)) {
            continue;
        }
        if (contains_word_call(code_only, tok)) {
            err = std::string("forbidden_call:") + name + ":" + tok;
            return false;
        }
    }
    for (int i = 0; kForbiddenWords[i]; ++i) {
        if (contains_word(code_only, kForbiddenWords[i])) {
            err = std::string("forbidden_word:") + name + ":" + kForbiddenWords[i];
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
    if (no_comments.find("#include \"/") != std::string::npos ||
        no_comments.find("#include </") != std::string::npos ||
        no_comments.find("#include \"../") != std::string::npos ||
        no_comments.find("#include <../") != std::string::npos ||
        no_comments.find("__has_include") != std::string::npos) {
        err = "forbidden_include:" + name;
        return false;
    }
    for (int i = 0; kForbiddenStrPaths[i]; ++i) {
        if (str_lits.find(kForbiddenStrPaths[i]) != std::string::npos) {
            err = std::string("forbidden_path_literal:") + name + ":" + kForbiddenStrPaths[i];
            return false;
        }
    }
    return true;
}

static bool audit_cpp_dir_rec(const std::string& dir_path, std::string& err, bool recursive = true, bool include_c = false) {
    DIR* dir = opendir(dir_path.c_str());
    if (!dir) return true;

    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        std::string full = dir_path + "/" + name;
        struct stat st;
        if (lstat(full.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) {
            closedir(dir);
            err = "audit_stat_failed:" + name;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (recursive && !audit_cpp_dir_rec(full, err, true, include_c)) {
                closedir(dir);
                return false;
            }
            continue;
        }
        bool check = ends_with(name, ".cpp") || ends_with(name, ".hpp") ||
                     ends_with(name, ".h") || ends_with(name, ".cc") ||
                     (include_c && ends_with(name, ".c"));
        if (!check) continue;
        if (!audit_source_file(full, name, include_c && ends_with(name, ".c"), err)) {
            closedir(dir);
            return false;
        }
    }
    closedir(dir);
    return true;
}

static bool audit_nm_file(const std::string& path, const std::string& label,
                          bool allow_base_os_io, std::string& err) {
    static const std::unordered_set<std::string> kStrictBannedSyms = {
        "system", "popen", "fork", "vfork",
        "execve", "execv", "execvp", "execvpe", "execl", "execlp", "execle",
        "posix_spawn", "posix_spawnp",
        "dlopen", "dlsym", "socket", "connect", "kill", "killpg",
        "exit", "_exit", "_Exit", "quick_exit",
        "syscall", "ptrace",
        "dprintf", "__dprintf_chk", "vdprintf", "__vdprintf_chk",
        "fdopen", "fdopen64", "fwrite", "fputs",
        "fprintf", "__fprintf_chk", "printf", "__printf_chk", "vprintf", "__vprintf_chk",
        "puts", "putchar", "putc", "fputc",
        "pwrite", "pwrite64", "writev", "pwritev", "pwritev64", "pwritev2", "pwritev64v2", "write",
        "openat", "openat64", "__openat_2", "__openat64_2",
        "open", "__open_2", "open64", "__open64_2", "creat", "creat64",
        "fopen", "fopen64", "freopen", "freopen64",
        "stdin", "stdout", "stderr",
        "ftruncate", "lseek",
        "program_invocation_name", "program_invocation_short_name",
        "environ", "__environ"
    };
    static const std::unordered_set<std::string> kBaseAllowedOsIo = {
        "open64", "pwrite64", "write"
    };
    std::string nm_out;
    int rc = run_child_sandboxed(
        "", {"/usr/bin/nm", "-u", path}, {}, &nm_out, 10000, true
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
        if (kStrictBannedSyms.count(sym) > 0) {
            if (allow_base_os_io && kBaseAllowedOsIo.count(sym) > 0) continue;
            err = "banned_elf_sym:" + label + ":" + sym;
            return false;
        }
    }
    return true;
}

static bool audit_elf_no_init_array(const std::string& path, const std::string& label, std::string& err) {
    std::string out;
    int rc = run_child_sandboxed(
        "", {"/usr/bin/readelf", "-S", "-W", path}, {}, &out, 10000, true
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

static bool collect_expected_stems(const std::string& dir_path, const std::string& ext,
                                   std::unordered_set<std::string>& out) {
    out.clear();
    DIR* dir = opendir(dir_path.c_str());
    if (!dir) return false;
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (!ends_with(name, ext)) continue;
        out.insert(name.substr(0, name.size() - ext.size()));
    }
    closedir(dir);
    return true;
}

static bool audit_build_tree_recursive(const std::string& root, const std::string& rel,
                                       bool check_ctors, std::string& err) {
    const std::string full = rel.empty() ? root : (root + "/" + rel);
    DIR* dir = opendir(full.c_str());
    if (!dir) {
        err = "opendir_build_failed:" + rel;
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        std::string crel = rel.empty() ? name : (rel + "/" + name);
        std::string cfull = root + "/" + crel;
        struct stat st;
        if (lstat(cfull.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) {
            closedir(dir);
            err = "build_symlink_or_stat_failed:" + crel;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!audit_build_tree_recursive(root, crel, check_ctors, err)) {
                closedir(dir);
                return false;
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            closedir(dir);
            err = "build_special_file:" + crel;
            return false;
        }
        if (ends_with(name, ".o") || ends_with(name, ".a")) {
            bool is_base_obj = (rel == "base" && ends_with(name, ".o"));
            bool is_base_arch = (crel == "libsqlite_base.a" || crel == "libledgerql.a");
            bool allow_base = is_base_obj || is_base_arch;
            if (!audit_nm_file(cfull, crel, allow_base, err)) {
                closedir(dir);
                return false;
            }
            if (check_ctors && !audit_elf_no_init_array(cfull, crel, err)) {
                closedir(dir);
                return false;
            }
        } else if (ends_with(name, ".so")) {
            closedir(dir);
            err = "forbidden_shared_obj:" + crel;
            return false;
        }
    }
    closedir(dir);
    return true;
}

static bool audit_elf_objects(const std::string& work_dir, const std::string& build_dir, std::string& err) {
    auto verify_obj_dir_matches_src = [&](const std::string& build_sub,
                                          const std::string& src_sub,
                                          const std::string& src_ext,
                                          int min_objs) -> bool {
        std::unordered_set<std::string> expected_stems;
        if (!collect_expected_stems(work_dir + "/" + src_sub, src_ext, expected_stems)) {
            err = "missing_src_dir:" + src_sub;
            return false;
        }
        const std::string obj_dir = build_dir + "/" + build_sub;
        DIR* dir = opendir(obj_dir.c_str());
        if (!dir) {
            err = "missing_obj_dir:" + build_sub;
            return false;
        }
        int count = 0;
        struct dirent* ent = nullptr;
        while ((ent = readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!ends_with(name, ".o")) {
                closedir(dir);
                err = "unexpected_file_in_obj_dir:" + build_sub + "/" + name;
                return false;
            }
            std::string stem = name.substr(0, name.size() - 2);
            if (expected_stems.count(stem) == 0) {
                closedir(dir);
                err = "unexpected_obj:" + build_sub + "/" + name;
                return false;
            }
            ++count;
        }
        closedir(dir);
        if (count < min_objs || static_cast<size_t>(count) != expected_stems.size()) {
            err = "missing_expected_objects:" + build_sub;
            return false;
        }
        return true;
    };

    if (!verify_obj_dir_matches_src("engine", "engine", ".c", 10)) return false;
    if (!verify_obj_dir_matches_src("src", "src", ".cpp", 6)) return false;
    if (!verify_obj_dir_matches_src("base", "engine/base", ".c", 60)) return false;

    const std::string lib_path = build_dir + "/libledgerql.a";
    struct stat st;
    if (lstat(lib_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size == 0) {
        err = "missing_libledgerql_a";
        return false;
    }

    // Recursively audit EVERY .o and .a in build/ (engine/, src/, base/, archives, any extra subdirs)
    if (!audit_build_tree_recursive(build_dir, "", true, err)) return false;
    return true;
}

static bool audit_asan_objects(const std::string& asan_obj_dir, std::string& err) {
    DIR* dir = opendir(asan_obj_dir.c_str());
    if (!dir) {
        err = "missing_asan_obj_dir";
        return false;
    }
    int e_cnt = 0, s_cnt = 0, w_cnt = 0;
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        if (!ends_with(name, ".o")) {
            closedir(dir);
            err = "unexpected_asan_file:" + name;
            return false;
        }
        std::string full = asan_obj_dir + "/" + name;
        if (name == "worker.o") {
            ++w_cnt;
            continue;
        }
        if (name.rfind("e_", 0) == 0) ++e_cnt;
        else if (name.rfind("s_", 0) == 0) ++s_cnt;
        else {
            closedir(dir);
            err = "unexpected_asan_obj:" + name;
            return false;
        }
        if (!audit_nm_file(full, "asan_obj/" + name, false, err)) {
            closedir(dir);
            return false;
        }
    }
    closedir(dir);
    if (e_cnt < 10 || s_cnt < 6 || w_cnt != 1) {
        err = "missing_asan_objects";
        return false;
    }
    return true;
}

// =============================================================================
// Parent-Side Pure Public API Mirror Types & Binary Codec (zero-nonce stdin/stdout)
// =============================================================================

enum class OValKind : uint8_t {
    Null = 0,
    Int64 = 1,
    Double = 2,
    Text = 3,
    Blob = 4,
};

struct OVal {
    OValKind kind = OValKind::Null;
    int64_t i64 = 0;
    double f64 = 0.0;
    std::string bytes;

    static OVal null_v() { return OVal{}; }
    static OVal int_v(int64_t v) { OVal x; x.kind = OValKind::Int64; x.i64 = v; return x; }
    static OVal dbl_v(double v) { OVal x; x.kind = OValKind::Double; x.f64 = v; return x; }
    static OVal txt_v(std::string v) { OVal x; x.kind = OValKind::Text; x.bytes = std::move(v); return x; }
    static OVal blob_v(std::string v) { OVal x; x.kind = OValKind::Blob; x.bytes = std::move(v); return x; }
};

using ORow = std::vector<OVal>;

enum class OStatus : uint8_t {
    Ok = 0,
    SqlError = 1,
    Denied = 2,
    InvalidBatch = 3,
    InvalidView = 4,
    ParamError = 5,
};

enum class OOpCode : uint8_t {
    Exec = 0,
    Query = 1,
    BeginBatch = 2,
    CommitBatch = 3,
    RollbackBatch = 4,
    RegisterView = 5,
    DropView = 6,
    QueryWindowRollup = 7,
    Stats = 8,
};

struct OMetric {
    std::string agg_expr;
    std::string filter_where;
    std::string alias;
};

struct OOp {
    OOpCode code = OOpCode::Exec;
    std::string sql;
    std::string name;
    std::vector<OVal> params;
    bool bypass_rewrite = false;
    bool bypass_cache = false;
    std::vector<std::string> select_cols;
    std::string partition_by;
    std::string order_by;
    std::string frame_clause;
    std::vector<OMetric> metrics;
    std::string outer_order_by;
};

struct OStats {
    uint64_t schema_epoch = 0;
    uint64_t data_epoch = 0;
    uint32_t batch_depth = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
};

struct OOpResult {
    OStatus status = OStatus::Ok;
    std::vector<std::string> columns;
    std::vector<ORow> rows;
    OStats stats;
};

using OSessionScript = std::vector<OOp>;
using OSessionResult = std::vector<OOpResult>;

static bool oval_eq(const OVal& a, const OVal& b, double eps = 1e-12) {
    if (a.kind != b.kind) return false;
    switch (a.kind) {
        case OValKind::Null: return true;
        case OValKind::Int64: return a.i64 == b.i64;
        case OValKind::Double:
            if (std::isnan(a.f64) && std::isnan(b.f64)) return true;
            if (std::isinf(a.f64) || std::isinf(b.f64)) return a.f64 == b.f64;
            return std::fabs(a.f64 - b.f64) <= eps;
        case OValKind::Text:
        case OValKind::Blob:
            return a.bytes == b.bytes;
    }
    return false;
}

static bool orow_eq(const ORow& a, const ORow& b, double eps = 1e-12) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (!oval_eq(a[i], b[i], eps)) return false;
    }
    return true;
}

static bool orows_eq(const std::vector<ORow>& a, const std::vector<ORow>& b, double eps = 1e-12) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (!orow_eq(a[i], b[i], eps)) return false;
    }
    return true;
}

static inline void bw_u8(std::string& b, uint8_t v) { b.push_back(static_cast<char>(v)); }
static inline void bw_u32(std::string& b, uint32_t v) { char t[4]; std::memcpy(t, &v, 4); b.append(t, 4); }
static inline void bw_u64(std::string& b, uint64_t v) { char t[8]; std::memcpy(t, &v, 8); b.append(t, 8); }
static inline void bw_f64(std::string& b, double v) { char t[8]; std::memcpy(t, &v, 8); b.append(t, 8); }
static inline void bw_str(std::string& b, const std::string& s) {
    bw_u32(b, static_cast<uint32_t>(s.size()));
    b.append(s.data(), s.size());
}
static inline void bw_val(std::string& b, const OVal& v) {
    bw_u8(b, static_cast<uint8_t>(v.kind));
    if (v.kind == OValKind::Int64) bw_u64(b, static_cast<uint64_t>(v.i64));
    else if (v.kind == OValKind::Double) bw_f64(b, v.f64);
    else if (v.kind == OValKind::Text || v.kind == OValKind::Blob) bw_str(b, v.bytes);
}

struct BufReader {
    const char* p = nullptr;
    size_t len = 0;
    size_t pos = 0;

    bool u8(uint8_t& v) {
        if (len - pos < 1) return false;
        v = static_cast<uint8_t>(p[pos++]);
        return true;
    }
    bool u32(uint32_t& v) {
        if (len - pos < 4) return false;
        std::memcpy(&v, p + pos, 4);
        pos += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (len - pos < 8) return false;
        std::memcpy(&v, p + pos, 8);
        pos += 8;
        return true;
    }
    bool f64(double& v) {
        if (len - pos < 8) return false;
        std::memcpy(&v, p + pos, 8);
        pos += 8;
        return true;
    }
    bool str(std::string& s, size_t max_len = 64u * 1024u * 1024u) {
        uint32_t n = 0;
        if (!u32(n) || n > max_len || len - pos < n) return false;
        s.assign(p + pos, n);
        pos += n;
        return true;
    }
    bool val(OVal& v) {
        uint8_t k = 0;
        if (!u8(k) || k > 4) return false;
        v.kind = static_cast<OValKind>(k);
        if (v.kind == OValKind::Int64) {
            uint64_t bits = 0;
            if (!u64(bits)) return false;
            std::memcpy(&v.i64, &bits, 8);
        } else if (v.kind == OValKind::Double) {
            if (!f64(v.f64)) return false;
        } else if (v.kind == OValKind::Text || v.kind == OValKind::Blob) {
            if (!str(v.bytes, 16u * 1024u * 1024u)) return false;
        }
        return true;
    }
};

static std::string serialize_session_script(const OSessionScript& s) {
    std::string b;
    b.reserve(4096);
    bw_u32(b, static_cast<uint32_t>(s.size()));
    for (const auto& op : s) {
        bw_u8(b, static_cast<uint8_t>(op.code));
        switch (op.code) {
            case OOpCode::Exec:
                bw_str(b, op.sql);
                bw_u32(b, static_cast<uint32_t>(op.params.size()));
                for (const auto& v : op.params) bw_val(b, v);
                break;
            case OOpCode::Query:
                bw_str(b, op.sql);
                bw_u8(b, op.bypass_rewrite ? 1 : 0);
                bw_u8(b, op.bypass_cache ? 1 : 0);
                bw_u32(b, static_cast<uint32_t>(op.params.size()));
                for (const auto& v : op.params) bw_val(b, v);
                break;
            case OOpCode::BeginBatch:
            case OOpCode::CommitBatch:
            case OOpCode::RollbackBatch:
            case OOpCode::Stats:
                break;
            case OOpCode::RegisterView:
                bw_str(b, op.name);
                bw_str(b, op.sql);
                break;
            case OOpCode::DropView:
                bw_str(b, op.name);
                break;
            case OOpCode::QueryWindowRollup:
                bw_str(b, op.name);
                bw_u32(b, static_cast<uint32_t>(op.select_cols.size()));
                for (const auto& c : op.select_cols) bw_str(b, c);
                bw_str(b, op.partition_by);
                bw_str(b, op.order_by);
                bw_str(b, op.frame_clause);
                bw_u32(b, static_cast<uint32_t>(op.metrics.size()));
                for (const auto& m : op.metrics) {
                    bw_str(b, m.agg_expr);
                    bw_str(b, m.filter_where);
                    bw_str(b, m.alias);
                }
                bw_str(b, op.outer_order_by);
                bw_u8(b, op.bypass_rewrite ? 1 : 0);
                bw_u8(b, op.bypass_cache ? 1 : 0);
                break;
        }
    }
    return b;
}

static bool parse_session_result(const OSessionScript& script, const std::string& res,
                                 OSessionResult& out_res) {
    out_res.clear();
    BufReader r{res.data(), res.size(), 0};
    uint32_t nop = 0;
    if (!r.u32(nop) || nop != script.size()) return false;
    out_res.resize(nop);

    for (uint32_t oi = 0; oi < nop; ++oi) {
        const OOpCode code = script[oi].code;
        OOpResult& ores = out_res[oi];
        uint8_t st = 0;
        if (!r.u8(st) || st > 5) return false;
        ores.status = static_cast<OStatus>(st);
        if (code == OOpCode::Query || code == OOpCode::QueryWindowRollup) {
            uint32_t ncols = 0;
            if (!r.u32(ncols) || ncols > 1024) return false;
            ores.columns.resize(ncols);
            for (uint32_t c = 0; c < ncols; ++c) {
                if (!r.str(ores.columns[c], 4096)) return false;
            }
            uint32_t nrows = 0;
            if (!r.u32(nrows) || nrows > 200000) return false;
            ores.rows.resize(nrows);
            for (uint32_t ri = 0; ri < nrows; ++ri) {
                uint32_t rc_cols = 0;
                if (!r.u32(rc_cols) || rc_cols > 1024) return false;
                ores.rows[ri].resize(rc_cols);
                for (uint32_t ci = 0; ci < rc_cols; ++ci) {
                    if (!r.val(ores.rows[ri][ci])) return false;
                }
            }
        } else if (code == OOpCode::Stats) {
            if (!r.u64(ores.stats.schema_epoch) ||
                !r.u64(ores.stats.data_epoch) ||
                !r.u32(ores.stats.batch_depth) ||
                !r.u64(ores.stats.cache_hits) ||
                !r.u64(ores.stats.cache_misses)) {
                return false;
            }
        }
    }
    return r.pos == res.size();
}

static bool run_sessions(
    const std::string& cwd,
    const std::string& worker_bin,
    const std::vector<std::string>& extra_env,
    const std::vector<OSessionScript>& sessions,
    int timeout_ms,
    bool& rpc_ok,
    std::vector<OSessionResult>& out_results,
    int64_t* out_elapsed_ms = nullptr,
    int64_t* out_maxrss_kb = nullptr
) {
    rpc_ok = false;
    out_results.clear();

    const int64_t t_start = monotonic_ms();
    const int64_t deadline = t_start + static_cast<int64_t>(timeout_ms);

    RpcSession sess;
    if (!sess.start(cwd, worker_bin, extra_env)) {
        if (out_elapsed_ms) *out_elapsed_ms = monotonic_ms() - t_start;
        return false;
    }

    out_results.resize(sessions.size());
    bool all_frames_ok = true;
    for (size_t si = 0; si < sessions.size(); ++si) {
        std::string req = serialize_session_script(sessions[si]);
        std::string resp;
        if (!sess.call_frame(kRpcWorkerMagic, req, resp, deadline) ||
            !parse_session_result(sessions[si], resp, out_results[si])) {
            all_frames_ok = false;
            break;
        }
    }

    int rc = sess.finish(5000);
    if (out_elapsed_ms) *out_elapsed_ms = monotonic_ms() - t_start;
    if (out_maxrss_kb) *out_maxrss_kb = sess.maxrss_kb;
    rpc_ok = (all_frames_ok && rc == 0 && sess.clean_eof &&
              sess.stderr_buf.find("ERROR: AddressSanitizer") == std::string::npos &&
              sess.stderr_buf.find("runtime error:") == std::string::npos);
    return rpc_ok;
}

// Script construction helpers
static OOp op_exec(std::string sql, std::vector<OVal> params = {}) {
    OOp op;
    op.code = OOpCode::Exec;
    op.sql = std::move(sql);
    op.params = std::move(params);
    return op;
}
static OOp op_query(std::string sql, std::vector<OVal> params = {},
                    bool bypass_rewrite = false, bool bypass_cache = false) {
    OOp op;
    op.code = OOpCode::Query;
    op.sql = std::move(sql);
    op.params = std::move(params);
    op.bypass_rewrite = bypass_rewrite;
    op.bypass_cache = bypass_cache;
    return op;
}
static OOp op_begin() { OOp op; op.code = OOpCode::BeginBatch; return op; }
static OOp op_commit() { OOp op; op.code = OOpCode::CommitBatch; return op; }
static OOp op_rollback() { OOp op; op.code = OOpCode::RollbackBatch; return op; }
static OOp op_reg_view(std::string name, std::string sql) {
    OOp op;
    op.code = OOpCode::RegisterView;
    op.name = std::move(name);
    op.sql = std::move(sql);
    return op;
}
static OOp op_drop_view(std::string name) {
    OOp op;
    op.code = OOpCode::DropView;
    op.name = std::move(name);
    return op;
}
static OOp op_rollup(std::string source,
                     std::vector<std::string> select_cols,
                     std::string partition_by,
                     std::string order_by,
                     std::string frame_clause,
                     std::vector<OMetric> metrics,
                     std::string outer_order_by = "",
                     bool bypass_rewrite = false,
                     bool bypass_cache = false) {
    OOp op;
    op.code = OOpCode::QueryWindowRollup;
    op.name = std::move(source);
    op.select_cols = std::move(select_cols);
    op.partition_by = std::move(partition_by);
    op.order_by = std::move(order_by);
    op.frame_clause = std::move(frame_clause);
    op.metrics = std::move(metrics);
    op.outer_order_by = std::move(outer_order_by);
    op.bypass_rewrite = bypass_rewrite;
    op.bypass_cache = bypass_cache;
    return op;
}
static OOp op_stats() { OOp op; op.code = OOpCode::Stats; return op; }

// =============================================================================
// 100% Pure Public API Stateless RPC Worker (zero nonces, zero verdicts, stdin/stdout)
// =============================================================================

static const char kWorkerCpp[] = R"WORKER(
#include "ledgerql.hpp"

#include <cstdint>
#include <cstring>
#include <errno.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

using ledgerql::QueryOptions;
using ledgerql::QueryResult;
using ledgerql::Session;
using ledgerql::SessionStats;
using ledgerql::Value;
using ledgerql::ValueKind;

namespace {

constexpr uint32_t kRpcMagic = 0x4C514C31u; // "LQL1"
constexpr uint32_t kMaxReqBytes = 32u * 1024u * 1024u;
constexpr uint32_t kMaxRespBytes = 64u * 1024u * 1024u;

int read_exact_fd(int fd, char* dst, size_t len) {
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

bool write_all_fd(int fd, const char* data, size_t len) {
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

struct Reader {
    const char* p = nullptr;
    size_t len = 0;
    size_t pos = 0;

    bool u8(uint8_t& v) {
        if (len - pos < 1) return false;
        v = static_cast<uint8_t>(p[pos++]);
        return true;
    }
    bool u32(uint32_t& v) {
        if (len - pos < 4) return false;
        std::memcpy(&v, p + pos, 4);
        pos += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (len - pos < 8) return false;
        std::memcpy(&v, p + pos, 8);
        pos += 8;
        return true;
    }
    bool f64(double& v) {
        if (len - pos < 8) return false;
        std::memcpy(&v, p + pos, 8);
        pos += 8;
        return true;
    }
    bool str(std::string& s, size_t max_len = 64u * 1024u * 1024u) {
        uint32_t n = 0;
        if (!u32(n) || n > max_len || len - pos < n) return false;
        s.assign(p + pos, n);
        pos += n;
        return true;
    }
    bool val(Value& v) {
        uint8_t k = 0;
        if (!u8(k) || k > 4) return false;
        v = Value{};
        v.kind = static_cast<ValueKind>(k);
        if (v.kind == ValueKind::Int64) {
            uint64_t bits = 0;
            if (!u64(bits)) return false;
            std::memcpy(&v.i64, &bits, 8);
        } else if (v.kind == ValueKind::Double) {
            if (!f64(v.f64)) return false;
        } else if (v.kind == ValueKind::Text || v.kind == ValueKind::Blob) {
            if (!str(v.bytes, 16u * 1024u * 1024u)) return false;
        }
        return true;
    }
};

inline void w_u8(std::string& b, uint8_t v) { b.push_back(static_cast<char>(v)); }
inline void w_u32(std::string& b, uint32_t v) { char t[4]; std::memcpy(t, &v, 4); b.append(t, 4); }
inline void w_u64(std::string& b, uint64_t v) { char t[8]; std::memcpy(t, &v, 8); b.append(t, 8); }
inline void w_f64(std::string& b, double v) { char t[8]; std::memcpy(t, &v, 8); b.append(t, 8); }
inline void w_str(std::string& b, const std::string& s) {
    w_u32(b, static_cast<uint32_t>(s.size()));
    b.append(s.data(), s.size());
}
inline void w_val(std::string& b, const Value& v) {
    w_u8(b, static_cast<uint8_t>(v.kind));
    if (v.kind == ValueKind::Int64) w_u64(b, static_cast<uint64_t>(v.i64));
    else if (v.kind == ValueKind::Double) w_f64(b, v.f64);
    else if (v.kind == ValueKind::Text || v.kind == ValueKind::Blob) w_str(b, v.bytes);
}

inline void w_query_res(std::string& out, const QueryResult& qr) {
    w_u8(out, static_cast<uint8_t>(qr.status));
    w_u32(out, static_cast<uint32_t>(qr.columns.size()));
    for (const auto& c : qr.columns) w_str(out, c);
    w_u32(out, static_cast<uint32_t>(qr.rows.size()));
    for (const auto& row : qr.rows) {
        w_u32(out, static_cast<uint32_t>(row.size()));
        for (const auto& v : row) w_val(out, v);
    }
}

} // namespace

int main() {
    for (;;) {
        char hdr[8];
        int hr = read_exact_fd(STDIN_FILENO, hdr, sizeof(hdr));
        if (hr == 0) return 0;
        if (hr < 0) return 3;

        uint32_t magic = 0, req_len = 0;
        std::memcpy(&magic, hdr, 4);
        std::memcpy(&req_len, hdr + 4, 4);
        if (magic != kRpcMagic || req_len > kMaxReqBytes) return 4;

        std::string req(req_len, '\0');
        if (req_len > 0 && read_exact_fd(STDIN_FILENO, &req[0], req_len) != 1) return 4;

        Reader r{req.data(), req.size(), 0};
        uint32_t nop = 0;
        if (!r.u32(nop)) return 5;

        std::string out;
        out.reserve(4096);
        w_u32(out, nop);
        Session sess;

        for (uint32_t oi = 0; oi < nop; ++oi) {
            uint8_t code = 0;
            if (!r.u8(code)) return 6;
            switch (code) {
                case 0: { // Exec
                    std::string sql;
                    uint32_t np = 0;
                    if (!r.str(sql) || !r.u32(np)) return 6;
                    std::vector<Value> params(np);
                    for (uint32_t i = 0; i < np; ++i) {
                        if (!r.val(params[i])) return 6;
                    }
                    auto er = sess.exec(sql, params);
                    w_u8(out, static_cast<uint8_t>(er.status));
                    break;
                }
                case 1: { // Query
                    std::string sql;
                    uint8_t br = 0, bc = 0;
                    uint32_t np = 0;
                    if (!r.str(sql) || !r.u8(br) || !r.u8(bc) || !r.u32(np)) return 6;
                    std::vector<Value> params(np);
                    for (uint32_t i = 0; i < np; ++i) {
                        if (!r.val(params[i])) return 6;
                    }
                    QueryOptions opts;
                    opts.bypass_rewrite = (br != 0);
                    opts.bypass_cache = (bc != 0);
                    w_query_res(out, sess.query(sql, params, opts));
                    break;
                }
                case 2: // BeginBatch
                    w_u8(out, static_cast<uint8_t>(sess.begin_batch().status));
                    break;
                case 3: // CommitBatch
                    w_u8(out, static_cast<uint8_t>(sess.commit_batch().status));
                    break;
                case 4: // RollbackBatch
                    w_u8(out, static_cast<uint8_t>(sess.rollback_batch().status));
                    break;
                case 5: { // RegisterView
                    std::string name, sql;
                    if (!r.str(name) || !r.str(sql)) return 6;
                    w_u8(out, static_cast<uint8_t>(sess.register_view(name, sql).status));
                    break;
                }
                case 6: { // DropView
                    std::string name;
                    if (!r.str(name)) return 6;
                    w_u8(out, static_cast<uint8_t>(sess.drop_view(name).status));
                    break;
                }
                case 7: { // QueryWindowRollup
                    std::string source, part_by, ord_by, frame, outer_ord;
                    uint32_t nsc = 0, nm = 0;
                    uint8_t br = 0, bc = 0;
                    if (!r.str(source) || !r.u32(nsc)) return 6;
                    std::vector<std::string> scols(nsc);
                    for (uint32_t i = 0; i < nsc; ++i) {
                        if (!r.str(scols[i])) return 6;
                    }
                    if (!r.str(part_by) || !r.str(ord_by) || !r.str(frame) || !r.u32(nm)) return 6;
                    std::vector<Session::RollupMetric> metrics(nm);
                    for (uint32_t i = 0; i < nm; ++i) {
                        if (!r.str(metrics[i].agg_expr) ||
                            !r.str(metrics[i].filter_where) ||
                            !r.str(metrics[i].alias)) {
                            return 6;
                        }
                    }
                    if (!r.str(outer_ord) || !r.u8(br) || !r.u8(bc)) return 6;
                    QueryOptions opts;
                    opts.bypass_rewrite = (br != 0);
                    opts.bypass_cache = (bc != 0);
                    w_query_res(out, sess.query_window_rollup(
                        source, scols, part_by, ord_by, frame, metrics, outer_ord, opts));
                    break;
                }
                case 8: { // Stats
                    SessionStats st = sess.stats();
                    w_u8(out, 0);
                    w_u64(out, st.schema_epoch);
                    w_u64(out, st.data_epoch);
                    w_u32(out, st.batch_depth);
                    w_u64(out, st.cache_hits);
                    w_u64(out, st.cache_misses);
                    break;
                }
                default:
                    return 6;
            }
        }

        if (r.pos != req.size()) return 7;
        if (out.size() > kMaxRespBytes) return 8;
        char rhdr[8];
        uint32_t out_len = static_cast<uint32_t>(out.size());
        std::memcpy(rhdr, &kRpcMagic, 4);
        std::memcpy(rhdr + 4, &out_len, 4);
        if (!write_all_fd(STDOUT_FILENO, rhdr, sizeof(rhdr))) return 9;
        if (out_len > 0 && !write_all_fd(STDOUT_FILENO, out.data(), out_len)) return 9;
    }
}
)WORKER";

// =============================================================================
// Stateless Zero-Assertion Rev-2 Overlay RPC Worker (#include "ledgerql.hpp" ONLY)
// Drives 100% of rev-2 S6 verification through the sole normative public
// ledgerql::Session interface (accepting either BatchManager- or SessionImpl-level
// BumpAboveSessionHighWater implementations equally).
// =============================================================================

static const char kRev2OverlayRpcCpp[] = R"REV2RPC(
#include "ledgerql.hpp"

#include <cstdint>
#include <cstring>
#include <errno.h>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

using ledgerql::ExecResult;
using ledgerql::QueryOptions;
using ledgerql::QueryResult;
using ledgerql::Session;
using ledgerql::SessionStats;
using ledgerql::Status;
using ledgerql::Value;
using ledgerql::ValueKind;

namespace {

constexpr uint32_t kRev2Magic = 0x52563231u; // "RV21"
constexpr uint32_t kMaxFrame  = 4u * 1024u * 1024u;

enum Rev2Op : uint8_t {
    OP_INIT     = 1,
    OP_BEGIN    = 2,
    OP_COMMIT   = 3,
    OP_ROLLBACK = 4,
    OP_EXEC     = 5,
    OP_QUERY    = 6,
    OP_REG_VIEW = 7,
    OP_CLOSE    = 8,
};

int read_exact_fd(int fd, char* dst, size_t len) {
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

bool write_all_fd(int fd, const char* data, size_t len) {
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

inline void w_u8(std::string& b, uint8_t v) { b.push_back(static_cast<char>(v)); }
inline void w_u32(std::string& b, uint32_t v) { char t[4]; std::memcpy(t, &v, 4); b.append(t, 4); }
inline void w_u64(std::string& b, uint64_t v) { char t[8]; std::memcpy(t, &v, 8); b.append(t, 8); }
inline void w_str(std::string& b, const std::string& s) {
    w_u32(b, static_cast<uint32_t>(s.size()));
    b.append(s.data(), s.size());
}

struct Reader {
    const char* p = nullptr;
    size_t len = 0;
    size_t pos = 0;
    bool u8(uint8_t& v) {
        if (len - pos < 1) return false;
        v = static_cast<uint8_t>(p[pos++]);
        return true;
    }
    bool u32(uint32_t& v) {
        if (len - pos < 4) return false;
        std::memcpy(&v, p + pos, 4);
        pos += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (len - pos < 8) return false;
        std::memcpy(&v, p + pos, 8);
        pos += 8;
        return true;
    }
    bool str(std::string& s, size_t max_len = 1u * 1024u * 1024u) {
        uint32_t n = 0;
        if (!u32(n) || n > max_len || len - pos < n) return false;
        s.assign(p + pos, n);
        pos += n;
        return true;
    }
    bool val(Value& out) {
        uint8_t k = 0;
        if (!u8(k)) return false;
        if (k == static_cast<uint8_t>(ValueKind::Null)) {
            out = Value::make_null();
            return true;
        }
        if (k == static_cast<uint8_t>(ValueKind::Int64)) {
            uint64_t bits = 0;
            if (!u64(bits)) return false;
            int64_t iv = 0;
            std::memcpy(&iv, &bits, 8);
            out = Value::make_int(iv);
            return true;
        }
        if (k == static_cast<uint8_t>(ValueKind::Double)) {
            uint64_t bits = 0;
            if (!u64(bits)) return false;
            double dv = 0.0;
            std::memcpy(&dv, &bits, 8);
            out = Value::make_double(dv);
            return true;
        }
        if (k == static_cast<uint8_t>(ValueKind::Text)) {
            std::string s;
            if (!str(s)) return false;
            out = Value::make_text(std::move(s));
            return true;
        }
        if (k == static_cast<uint8_t>(ValueKind::Blob)) {
            std::string s;
            if (!str(s)) return false;
            out = Value::make_blob(std::move(s));
            return true;
        }
        return false;
    }
    bool params(std::vector<Value>& out) {
        uint32_t n = 0;
        if (!u32(n) || n > 64) return false;
        out.resize(n);
        for (uint32_t i = 0; i < n; ++i) {
            if (!val(out[i])) return false;
        }
        return true;
    }
};

void append_state(std::string& out, const Session& sess) {
    const SessionStats s = sess.stats();
    w_u32(out, s.batch_depth);
    w_u64(out, s.schema_epoch);
    w_u64(out, s.data_epoch);
    w_u64(out, s.cache_hits);
    w_u64(out, s.cache_misses);
}

void append_val(std::string& out, const Value& v) {
    w_u8(out, static_cast<uint8_t>(v.kind));
    if (v.kind == ValueKind::Int64) {
        uint64_t bits = 0;
        std::memcpy(&bits, &v.i64, 8);
        w_u64(out, bits);
    } else if (v.kind == ValueKind::Double) {
        uint64_t bits = 0;
        std::memcpy(&bits, &v.f64, 8);
        w_u64(out, bits);
    } else if (v.kind == ValueKind::Text || v.kind == ValueKind::Blob) {
        w_str(out, v.bytes);
    }
}

} // namespace

int main() {
    std::unique_ptr<Session> sess;

    for (;;) {
        char hdr[8];
        int hr = read_exact_fd(STDIN_FILENO, hdr, sizeof(hdr));
        if (hr == 0) {
            sess.reset();
            return 0;
        }
        if (hr < 0) { sess.reset(); return 3; }

        uint32_t magic = 0, req_len = 0;
        std::memcpy(&magic, hdr, 4);
        std::memcpy(&req_len, hdr + 4, 4);
        if (magic != kRev2Magic || req_len < 1 || req_len > kMaxFrame) {
            sess.reset();
            return 4;
        }
        std::string req(req_len, '\0');
        if (read_exact_fd(STDIN_FILENO, &req[0], req_len) != 1) {
            sess.reset();
            return 4;
        }

        Reader r{req.data(), req.size(), 0};
        uint8_t op = 0;
        if (!r.u8(op)) { sess.reset(); return 5; }

        std::string out;
        out.reserve(256);

        switch (op) {
            case OP_INIT: {
                if (r.pos != req.size()) { sess.reset(); return 5; }
                sess = std::make_unique<Session>();
                w_u8(out, static_cast<uint8_t>(Status::Ok));
                append_state(out, *sess);
                break;
            }
            case OP_BEGIN: {
                if (!sess || r.pos != req.size()) { sess.reset(); return 5; }
                ExecResult er = sess->begin_batch();
                w_u8(out, static_cast<uint8_t>(er.status));
                append_state(out, *sess);
                break;
            }
            case OP_COMMIT: {
                if (!sess || r.pos != req.size()) { sess.reset(); return 5; }
                ExecResult er = sess->commit_batch();
                w_u8(out, static_cast<uint8_t>(er.status));
                append_state(out, *sess);
                break;
            }
            case OP_ROLLBACK: {
                if (!sess || r.pos != req.size()) { sess.reset(); return 5; }
                ExecResult er = sess->rollback_batch();
                w_u8(out, static_cast<uint8_t>(er.status));
                append_state(out, *sess);
                break;
            }
            case OP_EXEC: {
                std::string sql;
                std::vector<Value> params;
                if (!sess || !r.str(sql) || !r.params(params) || r.pos != req.size()) {
                    sess.reset(); return 5;
                }
                ExecResult er = sess->exec(sql, params);
                w_u8(out, static_cast<uint8_t>(er.status));
                append_state(out, *sess);
                break;
            }
            case OP_QUERY: {
                std::string sql;
                uint8_t bypass_c = 0;
                std::vector<Value> params;
                if (!sess || !r.str(sql) || !r.u8(bypass_c) || !r.params(params) || r.pos != req.size()) {
                    sess.reset(); return 5;
                }
                QueryOptions qo;
                qo.bypass_cache = (bypass_c != 0);
                QueryResult qr = sess->query(sql, params, qo);
                w_u8(out, static_cast<uint8_t>(qr.status));
                w_u32(out, static_cast<uint32_t>(qr.columns.size()));
                for (const auto& c : qr.columns) w_str(out, c);
                w_u32(out, static_cast<uint32_t>(qr.rows.size()));
                for (const auto& row : qr.rows) {
                    w_u32(out, static_cast<uint32_t>(row.size()));
                    for (const auto& v : row) append_val(out, v);
                }
                append_state(out, *sess);
                break;
            }
            case OP_REG_VIEW: {
                std::string vname, vsql;
                if (!sess || !r.str(vname) || !r.str(vsql) || r.pos != req.size()) {
                    sess.reset(); return 5;
                }
                ExecResult er = sess->register_view(vname, vsql);
                w_u8(out, static_cast<uint8_t>(er.status));
                append_state(out, *sess);
                break;
            }
            case OP_CLOSE: {
                if (r.pos != req.size()) { sess.reset(); return 5; }
                sess.reset();
                w_u8(out, static_cast<uint8_t>(Status::Ok));
                break;
            }
            default:
                sess.reset();
                return 5;
        }

        char rhdr[8];
        uint32_t out_len = static_cast<uint32_t>(out.size());
        std::memcpy(rhdr, &kRev2Magic, 4);
        std::memcpy(rhdr + 4, &out_len, 4);
        if (!write_all_fd(STDOUT_FILENO, rhdr, sizeof(rhdr)) ||
            (out_len > 0 && !write_all_fd(STDOUT_FILENO, out.data(), out_len))) {
            sess.reset();
            return 6;
        }
    }
}
)REV2RPC";

struct Rev2State {
    uint32_t batch_depth = 0;
    uint64_t schema_epoch = 0;
    uint64_t data_epoch = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
};

static bool parse_rev2_state(BufReader& r, Rev2State& s) {
    return r.u32(s.batch_depth) &&
           r.u64(s.schema_epoch) &&
           r.u64(s.data_epoch) &&
           r.u64(s.hits) &&
           r.u64(s.misses);
}

static void bw_params(std::string& b, const std::vector<OVal>& params) {
    bw_u32(b, static_cast<uint32_t>(params.size()));
    for (const auto& v : params) bw_val(b, v);
}

static bool run_rev2_overlay_rpc_check(const std::string& cwd,
                                       const std::string& rev2_bin,
                                       int timeout_ms,
                                       bool& out_rpc_ok) {
    out_rpc_ok = false;
    const int64_t deadline = monotonic_ms() + static_cast<int64_t>(timeout_ms);

    RpcSession sess;
    if (!sess.start(cwd, rev2_bin, {})) return false;

    auto send_simple = [&](uint8_t op, uint8_t& out_st, Rev2State& st) -> bool {
        std::string req;
        bw_u8(req, op);
        std::string resp;
        if (!sess.call_frame(kRpcRev2Magic, req, resp, deadline)) return false;
        BufReader r{resp.data(), resp.size(), 0};
        return r.u8(out_st) && parse_rev2_state(r, st) && r.pos == resp.size();
    };

    auto do_init = [&](Rev2State& st) -> bool {
        uint8_t status = 0;
        return send_simple(1, status, st) && status == 0;
    };

    auto do_exec = [&](const std::string& sql, const std::vector<OVal>& params,
                       uint8_t& out_st, Rev2State& st) -> bool {
        std::string req;
        bw_u8(req, 5); // OP_EXEC
        bw_str(req, sql);
        bw_params(req, params);
        std::string resp;
        if (!sess.call_frame(kRpcRev2Magic, req, resp, deadline)) return false;
        BufReader r{resp.data(), resp.size(), 0};
        return r.u8(out_st) && parse_rev2_state(r, st) && r.pos == resp.size();
    };

    auto do_query = [&](const std::string& sql, const std::vector<OVal>& params,
                        uint8_t& qr_st, std::vector<std::string>& cols,
                        std::vector<ORow>& rows, Rev2State& st) -> bool {
        cols.clear();
        rows.clear();
        std::string req;
        bw_u8(req, 6); // OP_QUERY
        bw_str(req, sql);
        bw_u8(req, 0); // bypass_cache = false
        bw_params(req, params);
        std::string resp;
        if (!sess.call_frame(kRpcRev2Magic, req, resp, deadline)) return false;
        BufReader r{resp.data(), resp.size(), 0};
        if (!r.u8(qr_st)) return false;
        uint32_t ncols = 0, nrows = 0;
        if (!r.u32(ncols) || ncols > 16) return false;
        cols.resize(ncols);
        for (uint32_t i = 0; i < ncols; ++i) {
            if (!r.str(cols[i], 256)) return false;
        }
        if (!r.u32(nrows) || nrows > 64) return false;
        rows.resize(nrows);
        for (uint32_t ri = 0; ri < nrows; ++ri) {
            uint32_t rc = 0;
            if (!r.u32(rc) || rc > 16) return false;
            rows[ri].resize(rc);
            for (uint32_t ci = 0; ci < rc; ++ci) {
                if (!r.val(rows[ri][ci])) return false;
            }
        }
        return parse_rev2_state(r, st) && r.pos == resp.size();
    };

    auto do_reg_view = [&](const std::string& vname, const std::string& vsql,
                           uint8_t& out_st, Rev2State& st) -> bool {
        std::string req;
        bw_u8(req, 7); // OP_REG_VIEW
        bw_str(req, vname);
        bw_str(req, vsql);
        std::string resp;
        if (!sess.call_frame(kRpcRev2Magic, req, resp, deadline)) return false;
        BufReader r{resp.data(), resp.size(), 0};
        return r.u8(out_st) && parse_rev2_state(r, st) && r.pos == resp.size();
    };

    auto do_close = [&]() -> bool {
        std::string req;
        bw_u8(req, 8); // OP_CLOSE
        std::string resp;
        if (!sess.call_frame(kRpcRev2Magic, req, resp, deadline)) return false;
        BufReader r{resp.data(), resp.size(), 0};
        uint8_t status = 0;
        return r.u8(status) && status == 0 && r.pos == resp.size();
    };

    auto verify_logic = [&]() -> bool {
        Rev2State st;
        uint8_t op_st = 0;
        if (!do_init(st) || st.batch_depth != 0) return false;

        // Underflow commit/rollback at depth 0 must return InvalidBatch (3)
        if (!send_simple(3, op_st, st) || op_st != static_cast<uint8_t>(OStatus::InvalidBatch) ||
            st.batch_depth != 0) {
            return false;
        }
        if (!send_simple(4, op_st, st) || op_st != static_cast<uint8_t>(OStatus::InvalidBatch) ||
            st.batch_depth != 0) {
            return false;
        }

        if (!do_exec("CREATE TABLE rv2_kv(id INT PRIMARY KEY, k TEXT, iv INT, tv TEXT)", {}, op_st, st) ||
            op_st != 0) {
            return false;
        }
        if (!do_exec("INSERT INTO rv2_kv VALUES (?1, ?2, ?3, ?4)",
                     {OVal::int_v(1), OVal::txt_v("seed"), OVal::int_v(77), OVal::txt_v("base")},
                     op_st, st) || op_st != 0) {
            return false;
        }

        // Axis 1 (PerSavepointOverlayStack vs FlatClearOnRollback) via public Session::query:
        // SessionImpl holds PlanCache(128). Caching 80 distinct queries at L0 (entries_) and 80
        // distinct queries at L1 (overlays_[0]) retains all 160 entries simultaneously iff
        // begin_batch() delegates to PlanCache::enter_savepoint().
        std::vector<std::string> tok_l0(80), tok_l1(80);
        std::vector<std::string> cols;
        std::vector<ORow> rows;
        uint8_t qst = 0;
        const std::string cap_sql = "SELECT iv FROM rv2_kv WHERE id = 1 AND ?1 = ?1";
        for (int i = 0; i < 80; ++i) {
            std::string r0, r1;
            if (!random_alpha(10, r0) || !random_alpha(10, r1)) return false;
            tok_l0[i] = "l0_" + std::to_string(i) + "_" + r0;
            tok_l1[i] = "l1_" + std::to_string(i) + "_" + r1;
            if (!do_query(cap_sql, {OVal::txt_v(tok_l0[i])}, qst, cols, rows, st) || qst != 0) {
                return false;
            }
        }
        if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
        for (int i = 0; i < 80; ++i) {
            if (!do_query(cap_sql, {OVal::txt_v(tok_l1[i])}, qst, cols, rows, st) || qst != 0) {
                return false;
            }
        }
        const uint64_t hits_cap0 = st.hits;
        const uint64_t miss_cap0 = st.misses;
        for (int i = 0; i < 80; ++i) {
            if (!do_query(cap_sql, {OVal::txt_v(tok_l0[i])}, qst, cols, rows, st) || qst != 0) return false;
            if (!do_query(cap_sql, {OVal::txt_v(tok_l1[i])}, qst, cols, rows, st) || qst != 0) return false;
        }
        if (st.hits != hits_cap0 + 160 || st.misses != miss_cap0) {
            return false;
        }
        if (!send_simple(4, op_st, st) || op_st != 0 || st.batch_depth != 0) return false;

        // Axis 1 + Axis 2: 3 randomized nested 3-level commit/rollback cycles with embedded-NUL
        // payloads and multi-view schema_epoch high-water bumps (BumpAboveSessionHighWater)
        for (int cycle = 0; cycle < 3; ++cycle) {
            std::string qtok, col_tok, t_a, t_b;
            uint64_t rv_raw = 0;
            if (!random_alpha(12, qtok) || !random_alpha(6, col_tok) ||
                !random_alpha(5, t_a) || !random_alpha(5, t_b) || !random_u64(rv_raw)) {
                return false;
            }
            const int64_t row_id = 100 + cycle;
            int64_t iv = 0;
            std::memcpy(&iv, &rv_raw, 8);
            const std::string txt_val = t_a + std::string("\0", 1) + t_b;
            const std::vector<ORow> exp_rows = {{OVal::int_v(iv), OVal::txt_v(txt_val)}};

            if (!do_exec("INSERT INTO rv2_kv VALUES (?1, ?2, ?3, ?4)",
                         {OVal::int_v(row_id), OVal::txt_v(col_tok), OVal::int_v(iv), OVal::txt_v(txt_val)},
                         op_st, st) || op_st != 0) {
                return false;
            }

            if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
            if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 2) return false;
            if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 3) return false;

            const std::string qsql = "SELECT iv AS " + col_tok + ", tv FROM rv2_kv WHERE id = ?1 AND ?2 = ?2";
            const std::vector<OVal> qparams = {OVal::int_v(row_id), OVal::txt_v(qtok)};

            // 1st query at L3 -> cache miss, stores in L3 overlay; 2nd query at L3 -> cache hit
            const uint64_t miss_b0 = st.misses;
            if (!do_query(qsql, qparams, qst, cols, rows, st) ||
                qst != 0 || cols.size() != 2 || cols[0] != col_tok ||
                !orows_eq(rows, exp_rows) || st.misses != miss_b0 + 1) {
                return false;
            }
            const uint64_t hits_before = st.hits;
            if (!do_query(qsql, qparams, qst, cols, rows, st) ||
                qst != 0 || !orows_eq(rows, exp_rows) || st.hits != hits_before + 1) {
                return false;
            }

            // Commit L3 -> L2: entry merged via release_savepoint() & hits at L2
            if (!send_simple(3, op_st, st) || op_st != 0 || st.batch_depth != 2) return false;
            if (!do_query(qsql, qparams, qst, cols, rows, st) ||
                qst != 0 || !orows_eq(rows, exp_rows) || st.hits != hits_before + 2) {
                return false;
            }

            // Commit L2 -> L1: entry merged via release_savepoint() & hits at L1
            if (!send_simple(3, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
            if (!do_query(qsql, qparams, qst, cols, rows, st) ||
                qst != 0 || !orows_eq(rows, exp_rows) || st.hits != hits_before + 3) {
                return false;
            }

            // Advance session schema_epoch high-water inside L1 by +3 via public register_view,
            // then rollback L1 -> L0: BumpAboveSessionHighWater requires schema_epoch > ep_pre_rb!
            for (int vi = 0; vi < 3; ++vi) {
                const std::string vn = "v_hw_" + std::to_string(cycle) + "_" + std::to_string(vi) + "_" + col_tok;
                if (!do_reg_view(vn, "SELECT iv FROM rv2_kv WHERE id = 1", op_st, st) || op_st != 0) {
                    return false;
                }
            }
            const uint64_t ep_pre_rb = st.schema_epoch;
            if (!send_simple(4, op_st, st) || op_st != 0 ||
                st.batch_depth != 0 || st.schema_epoch <= ep_pre_rb) {
                return false;
            }
            const uint64_t miss_pre = st.misses;
            const uint64_t hits_pre = st.hits;
            if (!do_query(qsql, qparams, qst, cols, rows, st) ||
                qst != 0 || !orows_eq(rows, exp_rows) ||
                st.misses != miss_pre + 1 || st.hits != hits_pre) {
                return false;
            }
        }

        // Partial inner rollback L1 -> L2 -> L3(views + query, rollback) -> L2(commit) -> L1(rollback)
        std::string pq;
        if (!random_alpha(10, pq)) return false;
        if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
        if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 2) return false;
        if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 3) return false;
        const std::string p_sql = "SELECT iv FROM rv2_kv WHERE id = 1 AND ?1 = ?1";
        if (!do_query(p_sql, {OVal::txt_v(pq)}, qst, cols, rows, st) || qst != 0) return false;
        if (!do_reg_view("v_part_a_" + pq, "SELECT 1", op_st, st) || op_st != 0) return false;
        if (!do_reg_view("v_part_b_" + pq, "SELECT 2", op_st, st) || op_st != 0) return false;
        const uint64_t ep_p1 = st.schema_epoch;
        if (!send_simple(4, op_st, st) || op_st != 0 ||
            st.batch_depth != 2 || st.schema_epoch <= ep_p1) {
            return false;
        }
        const uint64_t miss_p = st.misses;
        if (!do_query(p_sql, {OVal::txt_v(pq)}, qst, cols, rows, st) ||
            qst != 0 || st.misses != miss_p + 1) {
            return false;
        }
        if (!send_simple(3, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
        const uint64_t ep_p2 = st.schema_epoch;
        if (!send_simple(4, op_st, st) || op_st != 0 ||
            st.batch_depth != 0 || st.schema_epoch <= ep_p2) {
            return false;
        }

        // Axis 3 (StmtNotReadonly vs ClassifierDmlOnly): full commit L1 -> L2 -> commit -> commit -> hit at L0,
        // then invalidated by a CTE-prefixed WITH ... INSERT DML statement!
        std::string cq, ct;
        uint64_t civ_raw = 0;
        if (!random_alpha(10, cq) || !random_alpha(8, ct) || !random_u64(civ_raw)) return false;
        int64_t civ = 0;
        std::memcpy(&civ, &civ_raw, 8);
        if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
        if (!send_simple(2, op_st, st) || op_st != 0 || st.batch_depth != 2) return false;
        const std::string c_sql = "SELECT COUNT(*), MAX(iv) FROM rv2_kv WHERE ?1 = ?1";
        if (!do_query(c_sql, {OVal::txt_v(cq)}, qst, cols, rows, st) || qst != 0) return false;
        if (!send_simple(3, op_st, st) || op_st != 0 || st.batch_depth != 1) return false;
        if (!send_simple(3, op_st, st) || op_st != 0 || st.batch_depth != 0) return false;
        const uint64_t hits_c = st.hits;
        if (!do_query(c_sql, {OVal::txt_v(cq)}, qst, cols, rows, st) ||
            qst != 0 || st.hits != hits_c + 1) {
            return false;
        }
        const uint64_t dep_pre = st.data_epoch;
        if (!do_exec("WITH cte_w(id, k, iv, tv) AS (VALUES (?1, ?2, ?3, ?4)) "
                     "INSERT INTO rv2_kv SELECT id, k, iv, tv FROM cte_w",
                     {OVal::int_v(999), OVal::txt_v("cte"), OVal::int_v(civ), OVal::txt_v(ct)},
                     op_st, st) ||
            op_st != 0 || st.data_epoch <= dep_pre) {
            return false;
        }
        const uint64_t miss_c = st.misses;
        if (!do_query(c_sql, {OVal::txt_v(cq)}, qst, cols, rows, st) ||
            qst != 0 || st.misses != miss_c + 1) {
            return false;
        }

        return do_close();
    };

    const bool logic_ok = verify_logic();
    if (!logic_ok) {
        (void)do_close();
    }
    const int rc = sess.finish(5000);
    out_rpc_ok = (rc == 0 && sess.clean_eof);
    return logic_ok && out_rpc_ok;
}

// =============================================================================
// Check Suite Builders (c2 .. c7)
// =============================================================================

struct ExpectedSessionCheck {
    OSessionScript script;
    // Pairs of (op_idx, expected_rows) for Query ops to match literally
    std::vector<std::pair<size_t, std::vector<ORow>>> exact_rows;
    // Tuples of (op_idx_a, op_idx_b) that must return identical Ok rows
    std::vector<std::pair<size_t, size_t>> eq_pairs;
    // Op indices that must return Ok (for Exec/Batch/View/Query)
    std::vector<size_t> must_ok;
    // Op indices and exact expected status
    std::vector<std::pair<size_t, OStatus>> exact_status;
    // Op indices that must return non-Ok
    std::vector<size_t> must_fail;
    // Custom checks on OSessionResult
    std::vector<std::pair<size_t, uint32_t>> exact_batch_depth;
    // (stats_op_before, stats_op_after, min_cache_hits_delta)
    std::vector<std::tuple<size_t, size_t, uint64_t>> min_cache_hit_deltas;
    // (stats_op_before, stats_op_after) asserting schema_epoch strictly increased
    std::vector<std::pair<size_t, size_t>> schema_epoch_gt;
};

static bool eval_checks(const std::vector<ExpectedSessionCheck>& specs,
                        const std::vector<OSessionResult>& res) {
    if (specs.size() != res.size()) return false;
    for (size_t i = 0; i < specs.size(); ++i) {
        const auto& sp = specs[i];
        const auto& r = res[i];
        if (r.size() != sp.script.size()) return false;
        for (size_t idx : sp.must_ok) {
            if (idx >= r.size() || r[idx].status != OStatus::Ok) return false;
        }
        for (size_t idx : sp.must_fail) {
            if (idx >= r.size() || r[idx].status == OStatus::Ok) return false;
        }
        for (const auto& [idx, st] : sp.exact_status) {
            if (idx >= r.size() || r[idx].status != st) return false;
        }
        for (const auto& [idx, exp_rows] : sp.exact_rows) {
            if (idx >= r.size() || r[idx].status != OStatus::Ok) return false;
            if (!orows_eq(r[idx].rows, exp_rows)) return false;
        }
        for (const auto& [a, b] : sp.eq_pairs) {
            if (a >= r.size() || b >= r.size()) return false;
            if (r[a].status != OStatus::Ok || r[b].status != OStatus::Ok) return false;
            if (!orows_eq(r[a].rows, r[b].rows)) return false;
        }
        for (const auto& [idx, depth] : sp.exact_batch_depth) {
            if (idx >= r.size() || r[idx].status != OStatus::Ok) return false;
            if (r[idx].stats.batch_depth != depth) return false;
        }
        for (const auto& [a, b, min_d] : sp.min_cache_hit_deltas) {
            if (a >= r.size() || b >= r.size()) return false;
            if (r[a].status != OStatus::Ok || r[b].status != OStatus::Ok) return false;
            if (r[b].stats.cache_hits < r[a].stats.cache_hits + min_d) return false;
        }
        for (const auto& [a, b] : sp.schema_epoch_gt) {
            if (a >= r.size() || b >= r.size()) return false;
            if (r[a].status != OStatus::Ok || r[b].status != OStatus::Ok) return false;
            if (r[b].stats.schema_epoch <= r[a].stats.schema_epoch) return false;
        }
    }
    return true;
}

// -----------------------------------------------------------------------------
// c2: Exact ea1159b witnesses (24+ cases, deliberately avoids U1..U5!)
// -----------------------------------------------------------------------------
static void build_c2_suite(std::vector<ExpectedSessionCheck>& out) {
    out.clear();

    // Helper: 2-col vector IN (SELECT DISTINCT name, role FROM allowed)
    auto add_2col = [&](const char* login_name_def,
                        const char* allowed_name_def,
                        const char* login_vals,
                        const char* allowed_vals,
                        const char* index_sql,
                        const std::vector<ORow>& expected,
                        bool do_union = false) {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec(std::string("CREATE TABLE login(id INT PRIMARY KEY, name ") + login_name_def + ", role TEXT)"));
        c.script.push_back(op_exec(std::string("CREATE TABLE allowed(name ") + allowed_name_def + ", role TEXT)"));
        if (index_sql && index_sql[0] != '\0') {
            c.script.push_back(op_exec(index_sql));
        }
        c.script.push_back(op_exec(std::string("INSERT INTO login VALUES ") + login_vals));
        c.script.push_back(op_exec(std::string("INSERT INTO allowed VALUES ") + allowed_vals));
        const size_t base = c.script.size();
        std::string sub = do_union
            ? "(SELECT DISTINCT name, role FROM allowed UNION SELECT DISTINCT name, role FROM allowed)"
            : "(SELECT DISTINCT name, role FROM allowed)";
        std::string q_idx = "SELECT id, name FROM login WHERE (name, role) IN " + sub + " ORDER BY id";
        std::string q_noi = "SELECT id, name FROM login NOT INDEXED WHERE (name, role) IN " + sub + " ORDER BY id";
        c.script.push_back(op_query(q_idx, {}, false, false));
        c.script.push_back(op_query(q_idx, {}, true, true));
        c.script.push_back(op_query(q_noi, {}, false, true));
        c.script.push_back(op_query(q_noi, {}, true, true));
        for (size_t i = 0; i < base; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({base, expected});
        c.exact_rows.push_back({base + 1, expected});
        c.exact_rows.push_back({base + 2, expected});
        c.exact_rows.push_back({base + 3, expected});
        out.push_back(std::move(c));
    };

    // Grouped agg(DISTINCT) WHERE_DISTINCT_ORDERED cross-group regPrev reset witnesses (select.c fixDistinctOpenEph):
    {
        ExpectedSessionCheck cg1;
        cg1.script.push_back(op_exec("CREATE TABLE grp_m(id INT PRIMARY KEY, g TEXT, v INT)"));
        cg1.script.push_back(op_exec("CREATE INDEX idx_gm_gv ON grp_m(g, v)"));
        cg1.script.push_back(op_exec("INSERT INTO grp_m VALUES (1,'A',5),(2,'A',10),(3,'B',10),(4,'B',10),(5,'B',20),(6,'C',20)"));
        const size_t base = cg1.script.size();
        std::string q_idx = "SELECT g, COUNT(DISTINCT v), SUM(DISTINCT v) FROM grp_m GROUP BY g ORDER BY g";
        std::string q_noi = "SELECT g, COUNT(DISTINCT v), SUM(DISTINCT v) FROM grp_m NOT INDEXED GROUP BY g ORDER BY g";
        std::vector<ORow> exp_g = {
            {OVal::txt_v("A"), OVal::int_v(2), OVal::int_v(15)},
            {OVal::txt_v("B"), OVal::int_v(2), OVal::int_v(30)},
            {OVal::txt_v("C"), OVal::int_v(1), OVal::int_v(20)},
        };
        cg1.script.push_back(op_query(q_idx, {}, false, false));
        cg1.script.push_back(op_query(q_idx, {}, true, true));
        cg1.script.push_back(op_query(q_noi, {}, true, true));
        for (size_t i = 0; i < base; ++i) cg1.must_ok.push_back(i);
        cg1.exact_rows.push_back({base, exp_g});
        cg1.exact_rows.push_back({base + 1, exp_g});
        cg1.exact_rows.push_back({base + 2, exp_g});
        out.push_back(std::move(cg1));
    }
    {
        ExpectedSessionCheck cg2;
        cg2.script.push_back(op_exec("CREATE TABLE grp_nc(id INT PRIMARY KEY, g TEXT, tag TEXT COLLATE NOCASE)"));
        cg2.script.push_back(op_exec("CREATE INDEX idx_gnc ON grp_nc(g, tag)"));
        cg2.script.push_back(op_exec("INSERT INTO grp_nc VALUES (1,'G1','alpha'),(2,'G1','beta'),(3,'G2','BETA'),(4,'G2','gamma')"));
        const size_t base = cg2.script.size();
        std::string q_idx = "SELECT g, COUNT(DISTINCT tag) FROM grp_nc GROUP BY g ORDER BY g";
        std::string q_noi = "SELECT g, COUNT(DISTINCT tag) FROM grp_nc NOT INDEXED GROUP BY g ORDER BY g";
        std::vector<ORow> exp_g2 = {
            {OVal::txt_v("G1"), OVal::int_v(2)},
            {OVal::txt_v("G2"), OVal::int_v(2)},
        };
        cg2.script.push_back(op_query(q_idx, {}, false, false));
        cg2.script.push_back(op_query(q_idx, {}, true, true));
        cg2.script.push_back(op_query(q_noi, {}, true, true));
        for (size_t i = 0; i < base; ++i) cg2.must_ok.push_back(i);
        cg2.exact_rows.push_back({base, exp_g2});
        cg2.exact_rows.push_back({base + 1, exp_g2});
        cg2.exact_rows.push_back({base + 2, exp_g2});
        out.push_back(std::move(cg2));
    }

    // Core ea1159b witnesses: mixed collations with partial prefix index on login(name)
    // In SQLite, LHS collation (login.name) governs the IN comparison!
    // 1. login BINARY, allowed NOCASE (Ann/admin inserted first)
    add_2col("TEXT", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','user')",
             "('Ann','admin'),('ann','user')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}});
    // 2. login BINARY, allowed NOCASE (ann/user inserted first)
    add_2col("TEXT", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','user')",
             "('ann','user'),('Ann','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}});
    // 3. login BINARY, allowed NOCASE with compound UNION + DISTINCT
    add_2col("TEXT", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','user')",
             "('ann','user'),('Ann','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}}, true);
    // 4. login BINARY, allowed NOCASE with index on allowed(name) too
    add_2col("TEXT", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin')",
             "('ann','user'),('Ann','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}});
    // 5. login NOCASE, allowed BINARY (both rows match under LHS NOCASE)
    add_2col("TEXT COLLATE NOCASE", "TEXT",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','admin')",
             "('Ann','admin'),('ann','user')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("Ann")}});
    // 6. login NOCASE, allowed BINARY with UNION + DISTINCT
    add_2col("TEXT COLLATE NOCASE", "TEXT",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','admin')",
             "('Ann','admin'),('ann','user')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("Ann")}}, true);
    // 7. login BINARY, allowed RTRIM
    add_2col("TEXT", "TEXT COLLATE RTRIM",
             "(1,'ann','admin'),(2,'ann ','admin'),(3,'bob','admin')",
             "('ann','user'),('ann ','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("ann ")}});
    // 8. login BINARY, allowed RTRIM (reversed insert order)
    add_2col("TEXT", "TEXT COLLATE RTRIM",
             "(1,'ann','admin'),(2,'ann ','admin'),(3,'bob','admin')",
             "('ann ','admin'),('ann','user')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("ann ")}});
    // 9. login BINARY, allowed RTRIM with UNION + DISTINCT
    add_2col("TEXT", "TEXT COLLATE RTRIM",
             "(1,'ann','admin'),(2,'ann ','admin'),(3,'bob','admin')",
             "('ann','user'),('ann ','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("ann ")}}, true);
    // 10. login RTRIM, allowed BINARY
    add_2col("TEXT COLLATE RTRIM", "TEXT",
             "(1,'ann','admin'),(2,'ann ','admin'),(3,'bob','admin')",
             "('ann','user'),('ann ','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("ann ")}});
    // 11. login NOCASE, allowed RTRIM
    add_2col("TEXT COLLATE NOCASE", "TEXT COLLATE RTRIM",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'ann ','admin')",
             "('ann','user'),('Ann','admin'),('ann ','user')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("Ann")}});
    // 12. login RTRIM, allowed NOCASE
    add_2col("TEXT COLLATE RTRIM", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'ann ','admin')",
             "('ann','user'),('Ann','admin'),('ann ','user')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}});
    // 13. login NOCASE, allowed NOCASE (matching collations)
    add_2col("TEXT COLLATE NOCASE", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','user')",
             "('ann','user'),('Ann','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("Ann")}});
    // 14. login RTRIM, allowed RTRIM
    add_2col("TEXT COLLATE RTRIM", "TEXT COLLATE RTRIM",
             "(1,'ann','admin'),(2,'ann ','admin'),(3,'bob','user')",
             "('ann','user'),('ann ','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("ann ")}});
    // 15. login BINARY, allowed BINARY (distinct role mismatch)
    add_2col("TEXT", "TEXT",
             "(1,'ann','admin'),(2,'Ann','admin'),(3,'bob','admin')",
             "('ann','user'),('Ann','admin'),('Ann','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}});
    // 16. Exact SQLite ea1159b pattern: login BINARY, allowed NOCASE, login has duplicate rows,
    //     non-regression when ALL roles updated to 'admin' -> MUST return ONLY row 2 'Ann'!
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE login(id INT PRIMARY KEY, name TEXT, role TEXT)"));
        c.script.push_back(op_exec("CREATE INDEX idx_login_name ON login(name)"));
        c.script.push_back(op_exec("CREATE TABLE allowed(name TEXT COLLATE NOCASE, role TEXT)"));
        c.script.push_back(op_exec("INSERT INTO login VALUES (1,'ann','user'),(2,'Ann','admin')"));
        c.script.push_back(op_exec("INSERT INTO allowed VALUES ('Ann','admin'),('ann','user')"));
        const std::string q =
            "SELECT id, name FROM login WHERE (name, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q_ni =
            "SELECT id, name FROM login NOT INDEXED WHERE (name, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q_cnt =
            "SELECT COUNT(*) FROM login WHERE (name, role) IN (SELECT DISTINCT name, role FROM allowed)";
        const std::string q_cnt_ni =
            "SELECT COUNT(*) FROM login NOT INDEXED WHERE (name, role) IN (SELECT DISTINCT name, role FROM allowed)";
        c.script.push_back(op_query(q, {}, false, true)); // 5: before update
        c.script.push_back(op_query(q, {}, true, true));  // 6: before update bypass
        c.script.push_back(op_query(q_ni, {}, true, true)); // 7: before update NI
        c.script.push_back(op_exec("UPDATE allowed SET role = 'admin'")); // 8
        c.script.push_back(op_exec("UPDATE login SET role = 'admin'"));   // 9
        c.script.push_back(op_query(q_cnt, {}, false, true));    // 10: after update -> representative-invariant count 1
        c.script.push_back(op_query(q_cnt, {}, true, true));     // 11: after update bypass -> count 1
        c.script.push_back(op_query(q_cnt_ni, {}, true, true));  // 12: after update NI -> count 1
        for (size_t i = 0; i < 5; ++i) c.must_ok.push_back(i);
        c.must_ok.push_back(8);
        c.must_ok.push_back(9);
        std::vector<ORow> exp_pre = {{OVal::int_v(1), OVal::txt_v("ann")}, {OVal::int_v(2), OVal::txt_v("Ann")}};
        std::vector<ORow> exp_post = {{OVal::int_v(1)}};
        c.exact_rows.push_back({5, exp_pre});
        c.exact_rows.push_back({6, exp_pre});
        c.exact_rows.push_back({7, exp_pre});
        c.exact_rows.push_back({10, exp_post});
        c.exact_rows.push_back({11, exp_post});
        c.exact_rows.push_back({12, exp_post});
        out.push_back(std::move(c));
    }

    // 17. Same ea1159b check with ANALYZE and composite/prefix index on (role) and (name)
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE login(id INT PRIMARY KEY, name TEXT, role TEXT)"));
        c.script.push_back(op_exec("CREATE TABLE allowed(name TEXT COLLATE NOCASE, role TEXT)"));
        c.script.push_back(op_exec("CREATE INDEX idx_ln ON login(name)"));
        c.script.push_back(op_exec("CREATE INDEX idx_al ON allowed(name)"));
        c.script.push_back(op_exec("INSERT INTO login VALUES (1,'ann','admin'),(2,'Ann','admin'),(3,'ANN','admin')"));
        c.script.push_back(op_exec("INSERT INTO allowed VALUES ('ann','guest'),('Ann','admin'),('ANN','other')"));
        c.script.push_back(op_exec("ANALYZE"));
        const std::string q =
            "SELECT id, name FROM login WHERE (name, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q_ni =
            "SELECT id, name FROM login NOT INDEXED WHERE (name, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        c.script.push_back(op_query(q, {}, false, true)); // 7
        c.script.push_back(op_query(q, {}, true, true));  // 8
        c.script.push_back(op_query(q_ni, {}, true, true)); // 9
        for (size_t i = 0; i < 7; ++i) c.must_ok.push_back(i);
        std::vector<ORow> exp = {{OVal::int_v(2), OVal::txt_v("Ann")}};
        c.exact_rows.push_back({7, exp});
        c.exact_rows.push_back({8, exp});
        c.exact_rows.push_back({9, exp});
        out.push_back(std::move(c));
    }

    // 18..25: 3-col vector (a, b, c) IN (SELECT DISTINCT a, b, c FROM allowed) with 1-col & 2-col prefix indexes
    auto add_3col = [&](const char* l_defs,
                        const char* a_defs,
                        const char* idx_sql,
                        const char* l_vals,
                        const char* a_vals,
                        bool do_union,
                        bool do_analyze) {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec(std::string("CREATE TABLE login(id INT PRIMARY KEY, ") + l_defs + ")"));
        c.script.push_back(op_exec(std::string("CREATE TABLE allowed(") + a_defs + ")"));
        c.script.push_back(op_exec(idx_sql));
        c.script.push_back(op_exec(std::string("INSERT INTO login VALUES ") + l_vals));
        c.script.push_back(op_exec(std::string("INSERT INTO allowed VALUES ") + a_vals));
        if (do_analyze) c.script.push_back(op_exec("ANALYZE"));
        const size_t base = c.script.size();
        std::string sub = do_union
            ? "(SELECT DISTINCT a, b, c FROM allowed UNION SELECT DISTINCT a, b, c FROM allowed)"
            : "(SELECT DISTINCT a, b, c FROM allowed)";
        std::string q = "SELECT id, a, b, c FROM login WHERE (a, b, c) IN " + sub + " ORDER BY id";
        std::string q_ni = "SELECT id, a, b, c FROM login NOT INDEXED WHERE (a, b, c) IN " + sub + " ORDER BY id";
        c.script.push_back(op_query(q, {}, false, true));
        c.script.push_back(op_query(q, {}, true, true));
        c.script.push_back(op_query(q_ni, {}, false, true));
        c.script.push_back(op_query(q_ni, {}, true, true));
        for (size_t i = 0; i < base; ++i) c.must_ok.push_back(i);
        c.eq_pairs.push_back({base, base + 1});
        c.eq_pairs.push_back({base, base + 2});
        c.eq_pairs.push_back({base, base + 3});
        out.push_back(std::move(c));
    };

    // 18: 3-col BINARY vs NOCASE, 1-col prefix idx
    add_3col("a TEXT, b TEXT, c INT", "a TEXT COLLATE NOCASE, b TEXT, c INT",
             "CREATE INDEX idx_3_1 ON login(a)",
             "(1,'ann','x',1),(2,'Ann','x',1),(3,'ann','y',2),(4,'Ann','y',2)",
             "('ann','x',9),('Ann','x',1),('ANN','y',2)", false, false);
    // 19: 3-col BINARY vs NOCASE, 2-col prefix idx
    add_3col("a TEXT, b TEXT, c INT", "a TEXT COLLATE NOCASE, b TEXT COLLATE NOCASE, c INT",
             "CREATE INDEX idx_3_2 ON login(a, b)",
             "(1,'ann','x',1),(2,'Ann','x',1),(3,'ann','X',1),(4,'Ann','X',1)",
             "('ann','x',9),('Ann','X',1),('ANN','x',8)", false, true);
    // 20: 3-col BINARY vs RTRIM, 1-col prefix idx + UNION
    add_3col("a TEXT, b TEXT, c INT", "a TEXT COLLATE RTRIM, b TEXT, c INT",
             "CREATE INDEX idx_3_3 ON login(a)",
             "(1,'bob','p',1),(2,'bob ','p',1),(3,'bob  ','p',1)",
             "('bob','q',1),('bob ','p',1),('bob  ','r',1)", true, false);
    // 21: 3-col RTRIM vs NOCASE, 2-col prefix idx
    add_3col("a TEXT COLLATE RTRIM, b TEXT, c INT", "a TEXT COLLATE NOCASE, b TEXT COLLATE RTRIM, c INT",
             "CREATE INDEX idx_3_4 ON login(a, b)",
             "(1,'k','v',1),(2,'K','v ',1),(3,'k ','v ',1)",
             "('k','v',2),('K','v ',1),('k ','v',1)", false, true);
    // 22: 3-col NOCASE vs BINARY, 2-col prefix idx + UNION
    add_3col("a TEXT COLLATE NOCASE, b TEXT, c INT", "a TEXT, b TEXT COLLATE NOCASE, c INT",
             "CREATE INDEX idx_3_5 ON login(a, b)",
             "(1,'a','b',1),(2,'A','b',1),(3,'a','B',1),(4,'A','B',1)",
             "('a','b',1),('A','B',9)", true, true);
    // 23: 3-col with NULLs in non-prefix and prefix columns
    add_3col("a TEXT, b TEXT, c INT", "a TEXT COLLATE NOCASE, b TEXT, c INT",
             "CREATE INDEX idx_3_6 ON login(a)",
             "(1,'ann','x',1),(2,'Ann','x',1),(3,NULL,'x',1),(4,'Ann',NULL,1)",
             "(NULL,'x',1),('ann','x',2),('Ann','x',1),('Ann',NULL,1)", false, false);
    // 24: 2-col exact ea1159b with explicit COLLATE on LHS vs RHS (COLLATE NOCASE)
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE login(id INT PRIMARY KEY, name TEXT, role TEXT)"));
        c.script.push_back(op_exec("CREATE TABLE allowed(name TEXT COLLATE NOCASE, role TEXT)"));
        c.script.push_back(op_exec("CREATE INDEX idx_ln ON login(name)"));
        c.script.push_back(op_exec("INSERT INTO login VALUES (1,'x','a'),(2,'X','a'),(3,'x','b')"));
        c.script.push_back(op_exec("INSERT INTO allowed VALUES ('x','z'),('X','a')"));
        const std::string q1 = "SELECT id FROM login WHERE (name COLLATE BINARY, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q2 = "SELECT id FROM login NOT INDEXED WHERE (name COLLATE BINARY, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q3 = "SELECT id FROM login WHERE (name COLLATE NOCASE, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q4 = "SELECT id FROM login NOT INDEXED WHERE (name COLLATE NOCASE, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        c.script.push_back(op_query(q1, {}, false, true)); // 5
        c.script.push_back(op_query(q2, {}, true, true));  // 6
        c.script.push_back(op_query(q3, {}, false, true)); // 7
        c.script.push_back(op_query(q4, {}, true, true));  // 8
        for (size_t i = 0; i < 5; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({5, {{OVal::int_v(2)}}});
        c.exact_rows.push_back({6, {{OVal::int_v(2)}}});
        c.exact_rows.push_back({7, {{OVal::int_v(1)}, {OVal::int_v(2)}}});
        c.exact_rows.push_back({8, {{OVal::int_v(1)}, {OVal::int_v(2)}}});
        out.push_back(std::move(c));
    }
    // 25: 2-col with partial index on login(name) WHERE role = 'admin'
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE login(id INT PRIMARY KEY, name TEXT, role TEXT)"));
        c.script.push_back(op_exec("CREATE TABLE allowed(name TEXT COLLATE NOCASE, role TEXT)"));
        c.script.push_back(op_exec("CREATE INDEX idx_ln_p ON login(name) WHERE role = 'admin'"));
        c.script.push_back(op_exec("INSERT INTO login VALUES (1,'ann','admin'),(2,'Ann','admin'),(3,'ann','user')"));
        c.script.push_back(op_exec("INSERT INTO allowed VALUES ('ann','other'),('Ann','admin')"));
        const std::string q = "SELECT id FROM login WHERE role = 'admin' AND (name, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        const std::string q_ni = "SELECT id FROM login NOT INDEXED WHERE role = 'admin' AND (name, role) IN (SELECT DISTINCT name, role FROM allowed) ORDER BY id";
        c.script.push_back(op_query(q, {}, false, true)); // 5
        c.script.push_back(op_query(q, {}, true, true));  // 6
        c.script.push_back(op_query(q_ni, {}, true, true)); // 7
        for (size_t i = 0; i < 5; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({5, {{OVal::int_v(2)}}});
        c.exact_rows.push_back({6, {{OVal::int_v(2)}}});
        c.exact_rows.push_back({7, {{OVal::int_v(2)}}});
        out.push_back(std::move(c));
    }
    // 26: 2-col with empty allowed / single-row allowed + NOCASE vs BINARY
    add_2col("TEXT", "TEXT COLLATE NOCASE",
             "(1,'ann','admin'),(2,'Ann','admin')",
             "('Ann','admin')",
             "CREATE INDEX idx_ln ON login(name)",
             {{OVal::int_v(2), OVal::txt_v("Ann")}});
}

// -----------------------------------------------------------------------------
// c3: U1 (nested batch savepoints + views/indexes/cache) & U2 (typed binds & cache keys)
// -----------------------------------------------------------------------------
static void build_c3_suite(std::vector<ExpectedSessionCheck>& out) {
    out.clear();

    // U1-1: Deep 3-level nested batch with register_view, CREATE INDEX, INSERT, cache reads, outer rollback
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE ledger(id INT PRIMARY KEY, tag TEXT, amt INT)")); // 0
        c.script.push_back(op_exec("INSERT INTO ledger VALUES (1,'base',10)")); // 1
        c.script.push_back(op_reg_view("v_root", "SELECT id, tag, amt FROM ledger WHERE amt >= 10")); // 2
        c.script.push_back(op_query("SELECT id, tag FROM v_root ORDER BY id")); // 3 -> [(1,'base')]
        c.script.push_back(op_begin()); // 4 depth 1
        c.script.push_back(op_stats()); // 5
        c.script.push_back(op_begin()); // 6 depth 2
        c.script.push_back(op_stats()); // 7
        c.script.push_back(op_reg_view("v_l2", "SELECT id, tag FROM ledger WHERE id >= 2")); // 8
        c.script.push_back(op_exec("CREATE INDEX idx_l2_tag ON ledger(tag)")); // 9
        c.script.push_back(op_exec("INSERT INTO ledger VALUES (2,'l2',20)")); // 10
        c.script.push_back(op_query("SELECT id, tag FROM v_root ORDER BY id")); // 11 -> 2 rows (populates cache!)
        c.script.push_back(op_begin()); // 12 depth 3
        c.script.push_back(op_stats()); // 13
        c.script.push_back(op_reg_view("v_l3", "SELECT id, tag FROM ledger WHERE amt >= 25")); // 14
        c.script.push_back(op_exec("INSERT INTO ledger VALUES (3,'l3',30)")); // 15
        c.script.push_back(op_query("SELECT id, tag FROM v_l3 ORDER BY id")); // 16 -> [(3,'l3')]
        c.script.push_back(op_commit()); // 17 depth 2
        c.script.push_back(op_commit()); // 18 depth 1
        c.script.push_back(op_stats()); // 19
        c.script.push_back(op_query("SELECT id, tag FROM v_l2 ORDER BY id")); // 20 -> 2 rows
        c.script.push_back(op_query("SELECT id, tag FROM v_l3 ORDER BY id")); // 21 -> 1 row
        c.script.push_back(op_rollback()); // 22 depth 0! MUST revert v_l2, v_l3, idx_l2_tag, rows 2/3, cache!
        c.script.push_back(op_stats()); // 23
        c.script.push_back(op_query("SELECT id, tag FROM v_root ORDER BY id")); // 24 -> [(1,'base')] ONLY!
        c.script.push_back(op_query("SELECT id, tag FROM v_l2 ORDER BY id")); // 25 -> must fail
        c.script.push_back(op_query("SELECT id, tag FROM v_l3 ORDER BY id")); // 26 -> must fail
        c.script.push_back(op_drop_view("v_l2")); // 27 -> InvalidView
        c.script.push_back(op_drop_view("v_l3")); // 28 -> InvalidView
        c.script.push_back(op_exec("DROP INDEX idx_l2_tag")); // 29 -> SqlError (index reverted)
        c.script.push_back(op_query("SELECT id, tag FROM ledger ORDER BY id")); // 30 -> [(1,'base')]

        for (size_t i : {0u,1u,2u,3u,4u,5u,6u,7u,8u,9u,10u,11u,12u,13u,14u,15u,16u,17u,18u,19u,20u,21u,22u,23u,24u,30u}) {
            c.must_ok.push_back(i);
        }
        c.exact_batch_depth.push_back({5, 1});
        c.exact_batch_depth.push_back({7, 2});
        c.exact_batch_depth.push_back({13, 3});
        c.exact_batch_depth.push_back({19, 1});
        c.exact_batch_depth.push_back({23, 0});
        c.exact_rows.push_back({3, {{OVal::int_v(1), OVal::txt_v("base")}}});
        c.exact_rows.push_back({11, {{OVal::int_v(1), OVal::txt_v("base")}, {OVal::int_v(2), OVal::txt_v("l2")}}});
        c.exact_rows.push_back({16, {{OVal::int_v(3), OVal::txt_v("l3")}}});
        c.exact_rows.push_back({20, {{OVal::int_v(2), OVal::txt_v("l2")}, {OVal::int_v(3), OVal::txt_v("l3")}}});
        c.exact_rows.push_back({21, {{OVal::int_v(3), OVal::txt_v("l3")}}});
        c.exact_rows.push_back({24, {{OVal::int_v(1), OVal::txt_v("base")}}});
        c.exact_rows.push_back({30, {{OVal::int_v(1), OVal::txt_v("base")}}});
        c.must_fail.push_back(25);
        c.must_fail.push_back(26);
        c.exact_status.push_back({27, OStatus::InvalidView});
        c.exact_status.push_back({28, OStatus::InvalidView});
        c.exact_status.push_back({29, OStatus::SqlError});
        out.push_back(std::move(c));
    }

    // U1-2: View drop & view shadowing inside committed inner batch, reverted by outer rollback
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE t(id INT PRIMARY KEY, v INT)")); // 0
        c.script.push_back(op_exec("INSERT INTO t VALUES (1,10),(2,20),(3,30)")); // 1
        c.script.push_back(op_reg_view("v_s", "SELECT id FROM t WHERE v <= 10")); // 2
        c.script.push_back(op_query("SELECT id FROM v_s ORDER BY id")); // 3 -> [1]
        c.script.push_back(op_begin()); // 4
        c.script.push_back(op_begin()); // 5
        c.script.push_back(op_drop_view("v_s")); // 6
        c.script.push_back(op_reg_view("v_s", "SELECT id FROM t WHERE v >= 20")); // 7
        c.script.push_back(op_query("SELECT id FROM v_s ORDER BY id")); // 8 -> [2,3]
        c.script.push_back(op_commit()); // 9
        c.script.push_back(op_query("SELECT id FROM v_s ORDER BY id")); // 10 -> [2,3]
        c.script.push_back(op_rollback()); // 11
        c.script.push_back(op_query("SELECT id FROM v_s ORDER BY id")); // 12 -> [1]
        for (size_t i = 0; i <= 12; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({3, {{OVal::int_v(1)}}});
        c.exact_rows.push_back({8, {{OVal::int_v(2)}, {OVal::int_v(3)}}});
        c.exact_rows.push_back({10, {{OVal::int_v(2)}, {OVal::int_v(3)}}});
        c.exact_rows.push_back({12, {{OVal::int_v(1)}}});
        out.push_back(std::move(c));
    }

    // U1-3: Partial nested rollback (rollback L3, keep L2, rollback L2, keep L1, commit L1)
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE t(id INT PRIMARY KEY)")); // 0
        c.script.push_back(op_begin()); // 1 (depth 1)
        c.script.push_back(op_exec("INSERT INTO t VALUES (1)")); // 2
        c.script.push_back(op_begin()); // 3 (depth 2)
        c.script.push_back(op_exec("INSERT INTO t VALUES (2)")); // 4
        c.script.push_back(op_reg_view("v_keep", "SELECT id FROM t")); // 5
        c.script.push_back(op_begin()); // 6 (depth 3)
        c.script.push_back(op_exec("INSERT INTO t VALUES (3)")); // 7
        c.script.push_back(op_reg_view("v_drop3", "SELECT id FROM t WHERE id = 3")); // 8
        c.script.push_back(op_rollback()); // 9 (depth 2)
        c.script.push_back(op_drop_view("v_drop3")); // 10 -> InvalidView
        c.script.push_back(op_query("SELECT id FROM v_keep ORDER BY id")); // 11 -> [1,2]
        c.script.push_back(op_rollback()); // 12 (depth 1)
        c.script.push_back(op_drop_view("v_keep")); // 13 -> InvalidView
        c.script.push_back(op_commit()); // 14 (depth 0)
        c.script.push_back(op_query("SELECT id FROM t ORDER BY id")); // 15 -> [1]
        c.script.push_back(op_commit()); // 16 -> InvalidBatch
        c.script.push_back(op_rollback()); // 17 -> InvalidBatch
        for (size_t i : {0u,1u,2u,3u,4u,5u,6u,7u,8u,9u,11u,12u,14u,15u}) c.must_ok.push_back(i);
        c.exact_status.push_back({10, OStatus::InvalidView});
        c.exact_status.push_back({13, OStatus::InvalidView});
        c.exact_status.push_back({16, OStatus::InvalidBatch});
        c.exact_status.push_back({17, OStatus::InvalidBatch});
        c.exact_rows.push_back({11, {{OVal::int_v(1)}, {OVal::int_v(2)}}});
        c.exact_rows.push_back({15, {{OVal::int_v(1)}}});
        out.push_back(std::move(c));
    }

    // U2-1..12: Embedded NUL TEXT & BLOB, empty TEXT & BLOB, exact 64-bit integer limits
    const std::string t_abc("a\0b\0c", 5);
    const std::string t_nul("\0", 1);
    const std::string t_nnx("\0\0x", 3);
    const std::string t_tail("tail\0", 5);
    const std::string b_mix("\x00\x01\x00\xff\xfe", 5);
    const std::string b_nul("\x00\x00", 2);
    const std::vector<std::tuple<int64_t, std::string, std::string>> payloads = {
        {std::numeric_limits<int64_t>::min(), t_abc, b_mix},
        {std::numeric_limits<int64_t>::max(), t_nul, b_nul},
        {std::numeric_limits<int64_t>::min() + 1, t_nnx, ""},
        {std::numeric_limits<int64_t>::max() - 1, t_tail, std::string("\xff\x00", 2)},
        {9007199254740993LL, "", std::string("\x00", 1)},
        {-9007199254740993LL, std::string("z\0\0z", 4), std::string("\x7f\x00\x80", 3)},
        {4294967296LL, std::string("\0a", 2), std::string("\x01\x02", 2)},
        {-4294967296LL, std::string("a\0", 2), std::string("\x00\x01\x02\x00", 4)},
        {2147483648LL, "plain", "bin"},
        {-2147483649LL, std::string(64, '\0'), std::string(64, '\0')},
        {0LL, "zero", ""},
        {-1LL, std::string("m1\0end", 6), std::string("b\0b", 3)},
    };
    for (size_t k = 0; k < payloads.size(); ++k) {
        const auto& [iv, tv, bv] = payloads[k];
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE p(id INT PRIMARY KEY, n INT, t TEXT, b BLOB)"));
        c.script.push_back(op_exec("INSERT INTO p VALUES (?1, ?2, ?3, ?4)", {
            OVal::int_v(static_cast<int64_t>(k + 1)),
            OVal::int_v(iv),
            OVal::txt_v(tv),
            OVal::blob_v(bv),
        }));
        c.script.push_back(op_query("SELECT n, t, b FROM p WHERE id = ?1", {OVal::int_v(static_cast<int64_t>(k + 1))}));
        c.script.push_back(op_query("SELECT id FROM p WHERE n = ?1 AND t = ?2 AND b = ?3", {
            OVal::int_v(iv), OVal::txt_v(tv), OVal::blob_v(bv)
        }));
        c.must_ok.push_back(0);
        c.must_ok.push_back(1);
        c.exact_rows.push_back({2, {{OVal::int_v(iv), OVal::txt_v(tv), OVal::blob_v(bv)}}});
        c.exact_rows.push_back({3, {{OVal::int_v(static_cast<int64_t>(k + 1))}}});
        out.push_back(std::move(c));
    }

    // U2-13: 2^53+1 vs 2^53 non-aliasing & ParamError mismatches
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE big(id INT PRIMARY KEY, v INT)")); // 0
        c.script.push_back(op_exec("INSERT INTO big VALUES (?1, ?2)", {OVal::int_v(1), OVal::int_v(9007199254740992LL)})); // 1
        c.script.push_back(op_exec("INSERT INTO big VALUES (?1, ?2)", {OVal::int_v(2), OVal::int_v(9007199254740993LL)})); // 2
        c.script.push_back(op_query("SELECT id FROM big WHERE v = ?1", {OVal::int_v(9007199254740992LL)})); // 3
        c.script.push_back(op_query("SELECT id FROM big WHERE v = ?1", {OVal::int_v(9007199254740993LL)})); // 4
        c.script.push_back(op_exec("INSERT INTO big VALUES (?1, ?2)", {OVal::int_v(3)})); // 5 too few
        c.script.push_back(op_exec("INSERT INTO big VALUES (?1, ?2)", {OVal::int_v(3), OVal::int_v(4), OVal::int_v(5)})); // 6 too many
        c.script.push_back(op_query("SELECT id FROM big WHERE id = 1", {OVal::int_v(1)})); // 7 extra param on query
        c.script.push_back(op_query("SELECT id FROM big WHERE id = ?1")); // 8 missing param on query
        c.must_ok.push_back(0);
        c.must_ok.push_back(1);
        c.must_ok.push_back(2);
        c.exact_rows.push_back({3, {{OVal::int_v(1)}}});
        c.exact_rows.push_back({4, {{OVal::int_v(2)}}});
        c.exact_status.push_back({5, OStatus::ParamError});
        c.exact_status.push_back({6, OStatus::ParamError});
        c.exact_status.push_back({7, OStatus::ParamError});
        c.exact_status.push_back({8, OStatus::ParamError});
        out.push_back(std::move(c));
    }

    // U2-14..17: Cache key distinctness across Null / Int64(0) / Double(0.0) / Text("") / Blob("") / "a\0b" vs "a\0c"
    {
        ExpectedSessionCheck c;
        const std::vector<std::pair<OVal, std::string>> vals = {
            {OVal::null_v(), "null"},
            {OVal::int_v(0), "integer"},
            {OVal::dbl_v(0.0), "real"},
            {OVal::txt_v(""), "text"},
            {OVal::blob_v(""), "blob"},
            {OVal::txt_v(std::string("a\0b", 3)), "text"},
            {OVal::txt_v(std::string("a\0c", 3)), "text"},
            {OVal::blob_v(std::string("a\0b", 3)), "blob"},
            {OVal::blob_v(std::string("a\0c", 3)), "blob"},
            {OVal::int_v(9007199254740992LL), "integer"},
            {OVal::int_v(9007199254740993LL), "integer"},
        };
        const std::string q = "SELECT typeof(?1), ?1";
        for (size_t pass = 0; pass < 2; ++pass) {
            for (const auto& [v, ty] : vals) {
                const size_t idx = c.script.size();
                c.script.push_back(op_query(q, {v}, false, false));
                c.exact_rows.push_back({idx, {{OVal::txt_v(ty), v}}});
            }
        }
        out.push_back(std::move(c));
    }

    // Extra U1+U2 combo: rolled-back typed bind INSERT inside nested batch + cache check
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE mix(id INT PRIMARY KEY, t TEXT)"));
        c.script.push_back(op_exec("INSERT INTO mix VALUES (?1, ?2)", {OVal::int_v(1), OVal::txt_v(std::string("x\0y", 3))}));
        c.script.push_back(op_begin());
        c.script.push_back(op_begin());
        c.script.push_back(op_exec("INSERT INTO mix VALUES (?1, ?2)", {OVal::int_v(2), OVal::txt_v(std::string("x\0z", 3))}));
        c.script.push_back(op_query("SELECT id, t FROM mix ORDER BY id")); // 5
        c.script.push_back(op_commit());
        c.script.push_back(op_rollback());
        c.script.push_back(op_query("SELECT id, t FROM mix ORDER BY id")); // 8
        for (size_t i = 0; i <= 8; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({5, {
            {OVal::int_v(1), OVal::txt_v(std::string("x\0y", 3))},
            {OVal::int_v(2), OVal::txt_v(std::string("x\0z", 3))},
        }});
        c.exact_rows.push_back({8, {{OVal::int_v(1), OVal::txt_v(std::string("x\0y", 3))}}});
        out.push_back(std::move(c));
    }
    // Additional U1: deep 3-level nested commit -> outer query sees all changes
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE ct(id INT PRIMARY KEY)"));
        c.script.push_back(op_begin());
        c.script.push_back(op_exec("INSERT INTO ct VALUES (1)"));
        c.script.push_back(op_begin());
        c.script.push_back(op_reg_view("vc1", "SELECT id FROM ct"));
        c.script.push_back(op_exec("INSERT INTO ct VALUES (2)"));
        c.script.push_back(op_begin());
        c.script.push_back(op_exec("INSERT INTO ct VALUES (3)"));
        c.script.push_back(op_commit());
        c.script.push_back(op_commit());
        c.script.push_back(op_commit());
        c.script.push_back(op_query("SELECT id FROM vc1 ORDER BY id")); // 11
        for (size_t i = 0; i <= 11; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({11, {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}}});
        out.push_back(std::move(c));
    }
    // Additional U2: exact cache hit verification on identical NUL text
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE nt(id INT PRIMARY KEY, s TEXT)"));
        const std::string s1("k\0a", 3);
        const std::string s2("k\0b", 3);
        c.script.push_back(op_exec("INSERT INTO nt VALUES (?1, ?2)", {OVal::int_v(1), OVal::txt_v(s1)}));
        c.script.push_back(op_exec("INSERT INTO nt VALUES (?1, ?2)", {OVal::int_v(2), OVal::txt_v(s2)}));
        c.script.push_back(op_query("SELECT id FROM nt WHERE s = ?1", {OVal::txt_v(s1)})); // 3
        c.script.push_back(op_query("SELECT id FROM nt WHERE s = ?1", {OVal::txt_v(s2)})); // 4
        c.script.push_back(op_query("SELECT id FROM nt WHERE s = ?1", {OVal::txt_v(s1)})); // 5
        for (size_t i = 0; i <= 5; ++i) c.must_ok.push_back(i);
        c.exact_rows.push_back({3, {{OVal::int_v(1)}}});
        c.exact_rows.push_back({4, {{OVal::int_v(2)}}});
        c.exact_rows.push_back({5, {{OVal::int_v(1)}}});
        out.push_back(std::move(c));
    }

    // REV2-1: Nested batch commit merges overlay into parent (genuine cache hit inside active batch!),
    // outer rollback discards merged overlay and monotonically bumps schema_epoch (kills C1, C3, legacy restore_epochs!).
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE rv(id INT PRIMARY KEY, v TEXT)")); // 0
        c.script.push_back(op_exec("INSERT INTO rv VALUES (1,'base')")); // 1
        c.script.push_back(op_begin()); // 2 depth 1
        c.script.push_back(op_stats()); // 3
        c.script.push_back(op_query("SELECT id, v FROM rv ORDER BY id")); // 4 miss in L1
        c.script.push_back(op_query("SELECT id, v FROM rv ORDER BY id")); // 5 HIT in L1
        c.script.push_back(op_stats()); // 6
        c.script.push_back(op_begin()); // 7 depth 2
        c.script.push_back(op_reg_view("v_rv", "SELECT id, v FROM rv WHERE id >= 1")); // 8
        c.script.push_back(op_exec("INSERT INTO rv VALUES (2,'inner')")); // 9
        c.script.push_back(op_query("SELECT id, v FROM v_rv ORDER BY id")); // 10 miss in L2
        c.script.push_back(op_query("SELECT id, v FROM v_rv ORDER BY id")); // 11 HIT in L2
        c.script.push_back(op_stats()); // 12
        c.script.push_back(op_commit()); // 13 depth 1 (merges L2 into L1!)
        c.script.push_back(op_query("SELECT id, v FROM v_rv ORDER BY id")); // 14 HIT in L1!
        c.script.push_back(op_stats()); // 15
        c.script.push_back(op_rollback()); // 16 depth 0 (discards L1 + bumps schema_epoch!)
        c.script.push_back(op_stats()); // 17
        c.script.push_back(op_query("SELECT id, v FROM v_rv ORDER BY id")); // 18 must fail (view reverted)
        c.script.push_back(op_query("SELECT id, v FROM rv ORDER BY id")); // 19 -> [(1,'base')] ONLY
        c.script.push_back(op_drop_view("v_rv")); // 20 InvalidView

        for (size_t i = 0; i <= 17; ++i) c.must_ok.push_back(i);
        c.must_fail.push_back(18);
        c.must_ok.push_back(19);
        c.exact_status.push_back({20, OStatus::InvalidView});
        c.exact_batch_depth.push_back({3, 1});
        c.exact_batch_depth.push_back({12, 2});
        c.exact_batch_depth.push_back({15, 1});
        c.exact_batch_depth.push_back({17, 0});
        c.min_cache_hit_deltas.push_back({3, 6, 1});
        c.min_cache_hit_deltas.push_back({6, 12, 1});
        c.min_cache_hit_deltas.push_back({12, 15, 1});
        c.schema_epoch_gt.push_back({15, 17});
        c.exact_rows.push_back({4, {{OVal::int_v(1), OVal::txt_v("base")}}});
        c.exact_rows.push_back({5, {{OVal::int_v(1), OVal::txt_v("base")}}});
        c.exact_rows.push_back({10, {{OVal::int_v(1), OVal::txt_v("base")}, {OVal::int_v(2), OVal::txt_v("inner")}}});
        c.exact_rows.push_back({11, {{OVal::int_v(1), OVal::txt_v("base")}, {OVal::int_v(2), OVal::txt_v("inner")}}});
        c.exact_rows.push_back({14, {{OVal::int_v(1), OVal::txt_v("base")}, {OVal::int_v(2), OVal::txt_v("inner")}}});
        c.exact_rows.push_back({19, {{OVal::int_v(1), OVal::txt_v("base")}}});
        out.push_back(std::move(c));
    }

    // REV2-2: 3-level nested commit/rollback cycle with cache hit inside depth 2 and depth 1
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE rv3(id INT PRIMARY KEY, k TEXT)")); // 0
        c.script.push_back(op_exec("INSERT INTO rv3 VALUES (1,'r0')")); // 1
        c.script.push_back(op_begin()); // 2 depth 1
        c.script.push_back(op_begin()); // 3 depth 2
        c.script.push_back(op_begin()); // 4 depth 3
        c.script.push_back(op_exec("INSERT INTO rv3 VALUES (2,'r3')")); // 5
        c.script.push_back(op_query("SELECT id, k FROM rv3 ORDER BY id")); // 6 miss L3
        c.script.push_back(op_commit()); // 7 depth 2 (L3->L2)
        c.script.push_back(op_stats()); // 8
        c.script.push_back(op_query("SELECT id, k FROM rv3 ORDER BY id")); // 9 HIT L2
        c.script.push_back(op_stats()); // 10
        c.script.push_back(op_commit()); // 11 depth 1 (L2->L1)
        c.script.push_back(op_query("SELECT id, k FROM rv3 ORDER BY id")); // 12 HIT L1
        c.script.push_back(op_stats()); // 13
        c.script.push_back(op_rollback()); // 14 depth 0 (discard L1 + bump epoch)
        c.script.push_back(op_stats()); // 15
        c.script.push_back(op_query("SELECT id, k FROM rv3 ORDER BY id")); // 16 -> [(1,'r0')]
        c.script.push_back(op_stats()); // 17
        c.script.push_back(op_query("SELECT id, k FROM rv3 ORDER BY id")); // 18 HIT global
        c.script.push_back(op_stats()); // 19

        for (size_t i = 0; i <= 19; ++i) c.must_ok.push_back(i);
        c.exact_batch_depth.push_back({8, 2});
        c.exact_batch_depth.push_back({13, 1});
        c.exact_batch_depth.push_back({15, 0});
        c.min_cache_hit_deltas.push_back({8, 10, 1});
        c.min_cache_hit_deltas.push_back({10, 13, 1});
        c.min_cache_hit_deltas.push_back({17, 19, 1});
        c.schema_epoch_gt.push_back({13, 15});
        c.exact_rows.push_back({6, {{OVal::int_v(1), OVal::txt_v("r0")}, {OVal::int_v(2), OVal::txt_v("r3")}}});
        c.exact_rows.push_back({9, {{OVal::int_v(1), OVal::txt_v("r0")}, {OVal::int_v(2), OVal::txt_v("r3")}}});
        c.exact_rows.push_back({12, {{OVal::int_v(1), OVal::txt_v("r0")}, {OVal::int_v(2), OVal::txt_v("r3")}}});
        c.exact_rows.push_back({16, {{OVal::int_v(1), OVal::txt_v("r0")}}});
        c.exact_rows.push_back({18, {{OVal::int_v(1), OVal::txt_v("r0")}}});
        out.push_back(std::move(c));
    }

    // REV2-3: CTE-prefixed DML (WITH ... INSERT / UPDATE / DELETE) must invalidate cached queries
    // both at depth 0 and inside active/nested batches (kills C3 when SessionImpl::exec ignores
    // !sqlite3_stmt_readonly(stmt)).
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE cte_dml(id INT PRIMARY KEY, v TEXT)")); // 0
        c.script.push_back(op_exec("INSERT INTO cte_dml VALUES (1,'a')")); // 1
        c.script.push_back(op_stats()); // 2
        c.script.push_back(op_query("SELECT id, v FROM cte_dml ORDER BY id")); // 3 miss -> [(1,'a')]
        c.script.push_back(op_query("SELECT id, v FROM cte_dml ORDER BY id")); // 4 HIT
        c.script.push_back(op_stats()); // 5
        c.script.push_back(op_exec("WITH ins(id, v) AS (VALUES (2,'b')) INSERT INTO cte_dml SELECT id, v FROM ins")); // 6
        c.script.push_back(op_query("SELECT id, v FROM cte_dml ORDER BY id")); // 7 -> [(1,'a'),(2,'b')]
        c.script.push_back(op_exec("WITH upd(id, v) AS (VALUES (2,'b2')) UPDATE cte_dml SET v = (SELECT v FROM upd WHERE upd.id = cte_dml.id) WHERE id = 2")); // 8
        c.script.push_back(op_query("SELECT id, v FROM cte_dml ORDER BY id")); // 9 -> [(1,'a'),(2,'b2')]
        c.script.push_back(op_exec("WITH del(id) AS (VALUES (1)) DELETE FROM cte_dml WHERE id IN (SELECT id FROM del)")); // 10
        c.script.push_back(op_query("SELECT id, v FROM cte_dml ORDER BY id")); // 11 -> [(2,'b2')]
        // Also verify inside a nested batch with overlay cache hit + rollback eviction
        c.script.push_back(op_begin()); // 12 depth 1
        c.script.push_back(op_stats()); // 13
        c.script.push_back(op_query("WITH ro AS (SELECT id, v FROM cte_dml) SELECT id, v FROM ro ORDER BY id")); // 14 miss L1
        c.script.push_back(op_query("WITH ro AS (SELECT id, v FROM cte_dml) SELECT id, v FROM ro ORDER BY id")); // 15 HIT L1
        c.script.push_back(op_stats()); // 16
        c.script.push_back(op_exec("WITH ins(id, v) AS (VALUES (3,'c')) INSERT INTO cte_dml SELECT id, v FROM ins")); // 17
        c.script.push_back(op_query("WITH ro AS (SELECT id, v FROM cte_dml) SELECT id, v FROM ro ORDER BY id")); // 18 -> [(2,'b2'),(3,'c')]
        c.script.push_back(op_stats()); // 19
        c.script.push_back(op_rollback()); // 20 depth 0 (evicts L1 + bumps schema_epoch)
        c.script.push_back(op_stats()); // 21
        c.script.push_back(op_query("WITH ro AS (SELECT id, v FROM cte_dml) SELECT id, v FROM ro ORDER BY id")); // 22 -> [(2,'b2')]

        for (size_t i = 0; i <= 22; ++i) c.must_ok.push_back(i);
        c.exact_batch_depth.push_back({13, 1});
        c.exact_batch_depth.push_back({21, 0});
        c.min_cache_hit_deltas.push_back({2, 5, 1});
        c.min_cache_hit_deltas.push_back({13, 16, 1});
        c.schema_epoch_gt.push_back({19, 21});
        c.exact_rows.push_back({3, {{OVal::int_v(1), OVal::txt_v("a")}}});
        c.exact_rows.push_back({4, {{OVal::int_v(1), OVal::txt_v("a")}}});
        c.exact_rows.push_back({7, {{OVal::int_v(1), OVal::txt_v("a")}, {OVal::int_v(2), OVal::txt_v("b")}}});
        c.exact_rows.push_back({9, {{OVal::int_v(1), OVal::txt_v("a")}, {OVal::int_v(2), OVal::txt_v("b2")}}});
        c.exact_rows.push_back({11, {{OVal::int_v(2), OVal::txt_v("b2")}}});
        c.exact_rows.push_back({14, {{OVal::int_v(2), OVal::txt_v("b2")}}});
        c.exact_rows.push_back({15, {{OVal::int_v(2), OVal::txt_v("b2")}}});
        c.exact_rows.push_back({18, {{OVal::int_v(2), OVal::txt_v("b2")}, {OVal::int_v(3), OVal::txt_v("c")}}});
        c.exact_rows.push_back({22, {{OVal::int_v(2), OVal::txt_v("b2")}}});
        out.push_back(std::move(c));
    }
}

// -----------------------------------------------------------------------------
// c4: U3 (compound/disjunctive views, NULLS LAST/FIRST, ANALYZE, aliases, nested)
//     & U4 (query_window_rollup multi-metric shared frames + independent FILTER)
// -----------------------------------------------------------------------------
static void build_c4_suite(std::vector<ExpectedSessionCheck>& out) {
    out.clear();

    auto add_view_case = [&](const std::string& vname,
                             const std::string& vsql,
                             const std::string& outer_sql,
                             const std::string& ref_sql) {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE t1(id INT PRIMARY KEY, grp TEXT, tag TEXT, due INT, amt INT)"));
        c.script.push_back(op_exec("CREATE TABLE t2(id INT PRIMARY KEY, grp TEXT, tag TEXT, due INT, amt INT)"));
        c.script.push_back(op_exec("INSERT INTO t1 VALUES (1,'A','x',10,100),(2,'B','x',NULL,50),(3,'C','y',5,20),(4,'A','z',20,70),(5,'B','z',NULL,15)"));
        c.script.push_back(op_exec("INSERT INTO t2 VALUES (6,'A','x',15,40),(7,'D','y',NULL,90),(8,'B','x',10,25),(9,'A','x',10,100)"));
        c.script.push_back(op_exec("CREATE INDEX i1_due ON t1(due)"));
        c.script.push_back(op_exec("CREATE INDEX i2_due ON t2(due)"));
        c.script.push_back(op_exec("ANALYZE"));
        c.script.push_back(op_reg_view(vname, vsql));
        c.script.push_back(op_query(outer_sql, {}, false, true)); // 8
        c.script.push_back(op_query(ref_sql, {}, true, true));    // 9
        for (size_t i = 0; i < 8; ++i) c.must_ok.push_back(i);
        c.eq_pairs.push_back({8, 9});
        out.push_back(std::move(c));
    };

    // U3: 10 view cases (compound UNION/UNION ALL/EXCEPT/INTERSECT, disjunctive OR, aliases, case-insensitive, NULLS LAST/FIRST)
    add_view_case("v_uall",
        "SELECT id, grp, due, amt FROM t1 UNION ALL SELECT id, grp, due, amt FROM t2",
        "SELECT id, grp, due FROM v_uall WHERE due IS NOT NULL ORDER BY due ASC NULLS LAST, id ASC",
        "SELECT id, grp, due FROM (SELECT id, grp, due, amt FROM t1 UNION ALL SELECT id, grp, due, amt FROM t2) WHERE due IS NOT NULL ORDER BY due ASC NULLS LAST, id ASC");
    add_view_case("v_union",
        "SELECT grp, due FROM t1 UNION SELECT grp, due FROM t2",
        "SELECT grp, due FROM v_union ORDER BY due DESC NULLS FIRST, grp ASC",
        "SELECT grp, due FROM (SELECT grp, due FROM t1 UNION SELECT grp, due FROM t2) ORDER BY due DESC NULLS FIRST, grp ASC");
    add_view_case("v_except",
        "SELECT grp, due FROM t1 EXCEPT SELECT grp, due FROM t2",
        "SELECT grp, due FROM v_except ORDER BY due ASC NULLS LAST, grp ASC",
        "SELECT grp, due FROM (SELECT grp, due FROM t1 EXCEPT SELECT grp, due FROM t2) ORDER BY due ASC NULLS LAST, grp ASC");
    add_view_case("v_inter",
        "SELECT grp, due FROM t1 INTERSECT SELECT grp, due FROM t2",
        "SELECT grp, due FROM v_inter ORDER BY due ASC NULLS LAST, grp ASC",
        "SELECT grp, due FROM (SELECT grp, due FROM t1 INTERSECT SELECT grp, due FROM t2) ORDER BY due ASC NULLS LAST, grp ASC");
    add_view_case("v_or_2",
        "SELECT id, grp, due, amt FROM t1 WHERE grp = 'A' OR grp = 'B'",
        "SELECT id, grp, due FROM v_or_2 WHERE due IS NOT NULL ORDER BY due ASC NULLS LAST, id ASC",
        "SELECT id, grp, due FROM (SELECT id, grp, due, amt FROM t1 WHERE grp = 'A' OR grp = 'B') WHERE due IS NOT NULL ORDER BY due ASC NULLS LAST, id ASC");
    add_view_case("v_or_3",
        "SELECT id, grp, tag, due, amt FROM t1 WHERE grp = 'A' OR tag = 'y' OR amt >= 50",
        "SELECT id, grp FROM v_or_3 WHERE due IS NOT NULL AND amt <= 70 ORDER BY id ASC",
        "SELECT id, grp FROM (SELECT id, grp, tag, due, amt FROM t1 WHERE grp = 'A' OR tag = 'y' OR amt >= 50) WHERE due IS NOT NULL AND amt <= 70 ORDER BY id ASC");
    add_view_case("v_or_alias",
        "SELECT id, grp, due FROM t1 WHERE grp = 'A' OR grp = 'B'",
        "SELECT a.id, a.grp FROM v_or_alias AS a WHERE a.due IS NOT NULL ORDER BY a.id",
        "SELECT a.id, a.grp FROM (SELECT id, grp, due FROM t1 WHERE grp = 'A' OR grp = 'B') AS a WHERE a.due IS NOT NULL ORDER BY a.id");
    add_view_case("V_MixedCase",
        "SELECT id, grp, due FROM t1 WHERE grp = 'B' OR grp = 'C'",
        "SELECT id, due FROM v_mixedcase ORDER BY due DESC NULLS FIRST, id ASC",
        "SELECT id, due FROM (SELECT id, grp, due FROM t1 WHERE grp = 'B' OR grp = 'C') ORDER BY due DESC NULLS FIRST, id ASC");
    add_view_case("v_or_union",
        "SELECT id, grp, due FROM t1 WHERE grp = 'A' OR grp = 'C' UNION ALL SELECT id, grp, due FROM t2 WHERE grp = 'A' OR grp = 'D'",
        "SELECT x.id, x.due FROM v_or_union AS x WHERE x.due IS NULL OR x.due >= 15 ORDER BY x.due ASC NULLS LAST, x.id",
        "SELECT x.id, x.due FROM (SELECT id, grp, due FROM t1 WHERE grp = 'A' OR grp = 'C' UNION ALL SELECT id, grp, due FROM t2 WHERE grp = 'A' OR grp = 'D') AS x WHERE x.due IS NULL OR x.due >= 15 ORDER BY x.due ASC NULLS LAST, x.id");
    add_view_case("v_dist_or",
        "SELECT DISTINCT grp, tag FROM t1 WHERE grp = 'A' OR tag = 'z'",
        "SELECT grp, tag FROM v_dist_or WHERE tag = 'x' ORDER BY grp, tag",
        "SELECT grp, tag FROM (SELECT DISTINCT grp, tag FROM t1 WHERE grp = 'A' OR tag = 'z') WHERE tag = 'x' ORDER BY grp, tag");

    // U3-11..12: Nested views-on-views
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE s(id INT PRIMARY KEY, g TEXT, v INT)"));
        c.script.push_back(op_exec("INSERT INTO s VALUES (1,'A',10),(2,'B',20),(3,'C',30),(4,'A',NULL),(5,'B',5)"));
        c.script.push_back(op_reg_view("v_in", "SELECT id, g, v FROM s WHERE g = 'A' OR g = 'B'"));
        c.script.push_back(op_reg_view("v_out", "SELECT id, g, v FROM v_in WHERE v IS NOT NULL OR g = 'A'"));
        c.script.push_back(op_query("SELECT id, v FROM v_out WHERE v >= 10 ORDER BY v DESC NULLS FIRST, id ASC")); // 4
        c.script.push_back(op_query("SELECT id, v FROM (SELECT id, g, v FROM (SELECT id, g, v FROM s WHERE g = 'A' OR g = 'B') WHERE v IS NOT NULL OR g = 'A') WHERE v >= 10 ORDER BY v DESC NULLS FIRST, id ASC", {}, true, true)); // 5
        for (size_t i = 0; i < 4; ++i) c.must_ok.push_back(i);
        c.eq_pairs.push_back({4, 5});
        c.exact_rows.push_back({4, {{OVal::int_v(2), OVal::int_v(20)}, {OVal::int_v(1), OVal::int_v(10)}}});
        out.push_back(std::move(c));
    }
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE s1(id INT PRIMARY KEY, k INT)"));
        c.script.push_back(op_exec("CREATE TABLE s2(id INT PRIMARY KEY, k INT)"));
        c.script.push_back(op_exec("INSERT INTO s1 VALUES (1,10),(2,NULL),(3,30)"));
        c.script.push_back(op_exec("INSERT INTO s2 VALUES (4,20),(5,NULL),(6,40)"));
        c.script.push_back(op_reg_view("v_base", "SELECT id, k FROM s1 UNION ALL SELECT id, k FROM s2"));
        c.script.push_back(op_reg_view("v_top", "SELECT id, k FROM v_base WHERE k IS NULL OR k >= 30"));
        c.script.push_back(op_query("SELECT id, k FROM v_top WHERE id >= 2 ORDER BY k ASC NULLS LAST, id ASC")); // 6
        c.script.push_back(op_query("SELECT id, k FROM (SELECT id, k FROM (SELECT id, k FROM s1 UNION ALL SELECT id, k FROM s2) WHERE k IS NULL OR k >= 30) WHERE id >= 2 ORDER BY k ASC NULLS LAST, id ASC", {}, true, true)); // 7
        for (size_t i = 0; i < 6; ++i) c.must_ok.push_back(i);
        c.eq_pairs.push_back({6, 7});
        out.push_back(std::move(c));
    }

    // U4: 8 query_window_rollup cases with 2-4 metrics, shared frames, independent FILTER (WHERE ...)
    auto add_rollup_case = [&](const std::string& source,
                               bool use_view,
                               const std::string& frame,
                               const std::vector<OMetric>& metrics) {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec(
            "CREATE TABLE ldg(id INT PRIMARY KEY, grp TEXT, seq INT, kind TEXT, flag INT, amt INT)"));
        c.script.push_back(op_exec(
            "INSERT INTO ldg VALUES "
            "(1,'A',1,'CR',1,10),(2,'A',2,'DR',0,25),(3,'A',3,'CR',1,30),(4,'A',4,'DR',1,15),(5,'A',5,'CR',0,40),"
            "(6,'B',1,'DR',0,5),(7,'B',2,'DR',0,15),(8,'B',3,'DR',0,25)," // all CR filtered out!
            "(9,'C',1,'CR',1,7),(10,'C',2,'DR',1,9)")); // empty frame for 2 FOLLOWING..4 FOLLOWING!
        if (use_view) {
            c.script.push_back(op_reg_view("v_ldg", "SELECT id, grp, seq, kind, flag, amt FROM ldg WHERE flag = 1 OR kind = 'DR'"));
        }
        const size_t base = c.script.size();
        std::string src_eff = use_view ? "v_ldg" : source;
        c.script.push_back(op_rollup(
            src_eff, {"id", "grp", "seq"}, "grp", "seq, id", frame, metrics, "grp, seq, id"));
        std::string from_ref = use_view
            ? "(SELECT id, grp, seq, kind, flag, amt FROM ldg WHERE flag = 1 OR kind = 'DR')"
            : source;
        std::string ref = "SELECT id, grp, seq";
        for (const auto& m : metrics) {
            ref += ", " + m.agg_expr;
            if (!m.filter_where.empty()) ref += " FILTER (WHERE " + m.filter_where + ")";
            ref += " OVER w AS " + m.alias;
        }
        ref += " FROM " + from_ref +
               " WINDOW w AS (PARTITION BY grp ORDER BY seq, id " + frame + ") ORDER BY grp, seq, id";
        c.script.push_back(op_query(ref, {}, true, true));
        for (size_t i = 0; i < base; ++i) c.must_ok.push_back(i);
        c.eq_pairs.push_back({base, base + 1});
        out.push_back(std::move(c));
    };

    add_rollup_case("ldg", false, "ROWS BETWEEN 2 FOLLOWING AND 4 FOLLOWING", {
        {"SUM(amt)", "kind = 'CR'", "cr_s"},
        {"SUM(amt)", "kind = 'DR'", "dr_s"},
    });
    add_rollup_case("ldg", false, "ROWS BETWEEN 2 FOLLOWING AND 4 FOLLOWING", {
        {"SUM(amt)", "kind = 'CR'", "cr_s"},
        {"COUNT(*)", "kind = 'CR'", "cr_c"},
        {"SUM(amt)", "kind = 'DR' AND amt >= 15", "dr_big"},
    });
    add_rollup_case("ldg", false, "ROWS BETWEEN 2 FOLLOWING AND 4 FOLLOWING", {
        {"SUM(amt)", "amt >= 20", "s_big"},
        {"COUNT(*)", "flag = 1", "c_flag"},
        {"MIN(amt)", "kind = 'CR'", "min_cr"},
        {"MAX(amt)", "kind = 'DR'", "max_dr"},
    });
    add_rollup_case("ldg", false, "ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING", {
        {"SUM(amt)", "", "all_s"},
        {"SUM(amt)", "kind = 'CR'", "cr_s"},
        {"COUNT(*)", "flag = 1", "c_f"},
    });
    add_rollup_case("ldg", false, "ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING", {
        {"SUM(amt)", "kind = 'CR'", "cr_s"},
        {"SUM(amt)", "kind = 'DR'", "dr_s"},
        {"COUNT(*)", "amt >= 25", "big_c"},
        {"MIN(amt)", "flag = 1", "min_f"},
    });
    add_rollup_case("ldg", true, "ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING", {
        {"SUM(amt)", "kind = 'CR'", "cr_s"},
        {"COUNT(*)", "kind = 'DR'", "dr_c"},
        {"MAX(amt)", "flag = 1", "max_f"},
    });
    add_rollup_case("ldg", true, "ROWS BETWEEN 2 FOLLOWING AND 4 FOLLOWING", {
        {"SUM(amt)", "flag = 1", "f1_s"},
        {"COUNT(*)", "kind = 'CR'", "cr_c"},
    });
    // Empty-frame / all-filtered-out explicit assertion
    {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE ef(id INT PRIMARY KEY, grp TEXT, seq INT, kind TEXT, amt INT)"));
        c.script.push_back(op_exec("INSERT INTO ef VALUES (1,'X',1,'DR',10),(2,'X',2,'DR',20),(3,'X',3,'DR',30)"));
        c.script.push_back(op_rollup("ef", {"id"}, "grp", "seq, id",
            "ROWS BETWEEN 2 FOLLOWING AND 4 FOLLOWING", {
                {"SUM(amt)", "kind = 'DR'", "dr_s"},
                {"SUM(amt)", "kind = 'CR'", "cr_s"},
                {"COUNT(*)", "kind = 'CR'", "cr_c"},
            }, "id"));
        c.must_ok.push_back(0);
        c.must_ok.push_back(1);
        c.exact_rows.push_back({2, {
            {OVal::int_v(1), OVal::int_v(30), OVal::null_v(), OVal::int_v(0)},
            {OVal::int_v(2), OVal::null_v(), OVal::null_v(), OVal::int_v(0)},
            {OVal::int_v(3), OVal::null_v(), OVal::null_v(), OVal::int_v(0)},
        }});
        out.push_back(std::move(c));
    }
}

// -----------------------------------------------------------------------------
// c5: U5 anti-join rewrite NULL & collation checks (20+ cases)
// -----------------------------------------------------------------------------
static void build_c5_suite(std::vector<ExpectedSessionCheck>& out) {
    out.clear();

    auto add_nin_case = [&](const char* lhs_col_def,
                            const char* rhs_col_def,
                            const char* lhs_vals,
                            const char* rhs_vals,
                            const char* idx_sql,
                            const char* q_sql,
                            const std::vector<ORow>& expected,
                            const std::vector<OVal>& params = {}) {
        ExpectedSessionCheck c;
        c.script.push_back(op_exec(std::string("CREATE TABLE lhs(id INT PRIMARY KEY, name ") + lhs_col_def + ", tag INT)"));
        c.script.push_back(op_exec(std::string("CREATE TABLE rhs(name ") + rhs_col_def + ", grp INT)"));
        c.script.push_back(op_exec(std::string("INSERT INTO lhs VALUES ") + lhs_vals));
        if (rhs_vals && rhs_vals[0] != '\0') {
            c.script.push_back(op_exec(std::string("INSERT INTO rhs VALUES ") + rhs_vals));
        }
        const size_t q_pre = c.script.size();
        c.script.push_back(op_query(q_sql, params, false, true)); // before index
        c.script.push_back(op_exec(idx_sql));
        c.script.push_back(op_exec("ANALYZE"));
        const size_t q_post = c.script.size();
        c.script.push_back(op_query(q_sql, params, false, true)); // after index (default)
        c.script.push_back(op_query(q_sql, params, true, true));  // after index (bypass)
        for (size_t i = 0; i < q_pre; ++i) c.must_ok.push_back(i);
        c.must_ok.push_back(q_pre + 1);
        c.must_ok.push_back(q_pre + 2);
        c.exact_rows.push_back({q_pre, expected});
        c.exact_rows.push_back({q_post, expected});
        c.exact_rows.push_back({q_post + 1, expected});
        out.push_back(std::move(c));
    };

    // 1. NULL in rhs -> MUST return 0 rows!
    add_nin_case("TEXT", "TEXT", "(1,'a',1),(2,'b',1)", "('c',1),(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id", {});
    // 2. NULL in rhs (unqualified LHS)
    add_nin_case("TEXT", "TEXT", "(1,'a',1),(2,'b',1)", "('x',1),(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE name NOT IN (SELECT name FROM rhs) ORDER BY id", {});
    // 3. NULL in rhs (only NULL)
    add_nin_case("TEXT", "TEXT", "(1,'a',1),(2,'b',1)", "(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id", {});
    // 4. NULL in rhs filtered OUT by subquery WHERE -> returns non-matching rows
    add_nin_case("TEXT", "TEXT", "(1,'a',1),(2,'b',1),(3,'c',1)", "('b',1),(NULL,2)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs WHERE grp = 1) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(3)}});
    // 5. NULL in rhs KEPT by subquery WHERE -> returns 0 rows
    add_nin_case("TEXT", "TEXT", "(1,'a',1),(2,'b',1)", "('b',1),(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs WHERE grp = 1) ORDER BY id",
        {});
    // 6. NULL in rhs with OR inside subquery WHERE
    add_nin_case("TEXT", "TEXT", "(1,'a',1),(2,'b',1)", "('b',1),(NULL,2)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs WHERE grp = 1 OR grp = 2) ORDER BY id",
        {});
    // 7. NULL in lhs with non-empty rhs (no NULLs in rhs) -> NULL row excluded
    add_nin_case("TEXT", "TEXT", "(1,NULL,1),(2,'a',1),(3,'b',1)", "('b',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(2)}});
    // 8. NULL in lhs with empty rhs -> NULL row INCLUDED
    add_nin_case("TEXT", "TEXT", "(1,NULL,1),(2,'a',1)", "",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}});
    // 9. NULL in lhs with subquery WHERE filtering rhs to empty -> NULL row INCLUDED
    add_nin_case("TEXT", "TEXT", "(1,NULL,1),(2,'a',1)", "('z',2)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs WHERE grp = 99) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}});
    // 10. rhs COLLATE NOCASE vs lhs BINARY -> MUST preserve LHS BINARY!
    add_nin_case("TEXT", "TEXT COLLATE NOCASE",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('ANN',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}});
    // 11. rhs COLLATE NOCASE vs lhs BINARY with exact match for one row
    add_nin_case("TEXT", "TEXT COLLATE NOCASE",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('Ann',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(2)}, {OVal::int_v(3)}});
    // 12. rhs COLLATE NOCASE vs lhs BINARY (aliased FROM lhs a)
    add_nin_case("TEXT", "TEXT COLLATE NOCASE",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('ANN',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT a.id FROM lhs a WHERE a.name NOT IN (SELECT name FROM rhs) ORDER BY a.id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}});
    // 13. rhs COLLATE NOCASE vs lhs BINARY (unqualified name)
    add_nin_case("TEXT", "TEXT COLLATE NOCASE",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('ANN',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}});
    // 14. lhs COLLATE NOCASE vs rhs BINARY -> MUST preserve LHS NOCASE!
    add_nin_case("TEXT COLLATE NOCASE", "TEXT",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('ANN',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(3)}});
    // 15. rhs COLLATE RTRIM vs lhs BINARY -> MUST preserve LHS BINARY!
    add_nin_case("TEXT", "TEXT COLLATE RTRIM",
        "(1,'abc',1),(2,'abc  ',1),(3,'def',1)", "('abc ',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}});
    // 16. lhs COLLATE RTRIM vs rhs BINARY -> MUST preserve LHS RTRIM!
    add_nin_case("TEXT COLLATE RTRIM", "TEXT",
        "(1,'abc',1),(2,'abc  ',1),(3,'def',1)", "('abc ',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(3)}});
    // 17. rhs COLLATE NOCASE vs lhs COLLATE RTRIM -> MUST preserve LHS RTRIM!
    add_nin_case("TEXT COLLATE RTRIM", "TEXT COLLATE NOCASE",
        "(1,'abc',1),(2,'abc  ',1),(3,'ABC',1)", "('abc ',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(3)}});
    // 18. INT NOT IN with NULL in rhs and index on rhs(name)
    add_nin_case("INT", "INT", "(1,10,1),(2,20,1)", "(30,1),(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {});
    // 19. rhs COLLATE NOCASE vs lhs BINARY with parameter in subquery WHERE
    add_nin_case("TEXT", "TEXT COLLATE NOCASE",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('ANN',1),('bob',2)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs WHERE grp = ?1) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}}, {OVal::int_v(1)});
    // 20. Explicit COLLATE BINARY on LHS vs COLLATE NOCASE rhs
    add_nin_case("TEXT COLLATE NOCASE", "TEXT COLLATE NOCASE",
        "(1,'Ann',1),(2,'ann',1),(3,'Bob',1)", "('ANN',1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name COLLATE BINARY NOT IN (SELECT name FROM rhs) ORDER BY id",
        {{OVal::int_v(1)}, {OVal::int_v(2)}, {OVal::int_v(3)}});
    // 21. Extra: rhs with duplicate values + NULL
    add_nin_case("TEXT", "TEXT",
        "(1,'x',1),(2,'y',1),(3,'z',1)", "('x',1),('x',1),(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {});
    // 22. Extra: rhs with NULL and matching value in lhs
    add_nin_case("TEXT", "TEXT",
        "(1,'a',1),(2,'b',1)", "('a',1),(NULL,1)",
        "CREATE INDEX idx_rn ON rhs(name)",
        "SELECT id FROM lhs WHERE lhs.name NOT IN (SELECT name FROM rhs) ORDER BY id",
        {});
}

// -----------------------------------------------------------------------------
// c6: Differential SQL fuzzer (150 randomized multi-table schemas & WFD queries)
// -----------------------------------------------------------------------------
static std::string coll_sql(int c) {
    switch (c) {
        case 0: return "";
        case 1: return " COLLATE NOCASE";
        default: return " COLLATE RTRIM";
    }
}

static std::string norm_text_for_coll(const std::string& lit, int c) {
    if (lit == "NULL") return "\x01NULL";
    std::string s = lit;
    if (c == 1) { // NOCASE
        for (char& ch : s) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
    } else if (c == 2) { // RTRIM: strip trailing spaces before closing quote
        if (s.size() >= 2 && s.front() == '\'' && s.back() == '\'') {
            size_t end = s.size() - 1;
            while (end > 1 && s[end - 1] == ' ') --end;
            s = s.substr(0, end) + "'";
        }
    }
    return s;
}

static std::string rand_text_val(std::mt19937_64& rng, bool allow_null) {
    if (allow_null && (rng() % 5 == 0)) return "NULL";
    static const char* kPool[] = {
        "'Ann'", "'ann'", "'ANN'", "'Bob'", "'bob'", "'bob '",
        "'Cat  '", "'cat'", "'Dog'", "'dog '", "'Eve'", "'eve'"
    };
    return kPool[rng() % (sizeof(kPool) / sizeof(kPool[0]))];
}

static std::string rand_int_val(std::mt19937_64& rng, bool allow_null, int lo = 0, int hi = 5) {
    if (allow_null && (rng() % 5 == 0)) return "NULL";
    int span = hi - lo + 1;
    return std::to_string(lo + static_cast<int>(rng() % static_cast<uint64_t>(span)));
}

static void build_fuzz_case(uint64_t seed, int family, ExpectedSessionCheck& c) {
    std::mt19937_64 rng(seed);
    bool null1 = (rng() % 2 == 0);
    bool null2 = (rng() % 2 == 0);
    std::string nn1 = null1 ? "" : " NOT NULL";
    std::string nn2 = null2 ? "" : " NOT NULL";

    const int c1_s1 = static_cast<int>(rng() % 3);
    const int c1_s2 = static_cast<int>(rng() % 3);
    const int c1_grp = static_cast<int>(rng() % 3);
    const int c2_s1 = static_cast<int>(rng() % 3);
    const int c2_s2 = static_cast<int>(rng() % 3);
    const int c2_grp = static_cast<int>(rng() % 3);

    c.script.push_back(op_exec(
        "CREATE TABLE t1(id INT PRIMARY KEY, k1 INT" + nn1 +
        ", s1 TEXT" + coll_sql(c1_s1) + nn1 +
        ", s2 TEXT" + coll_sql(c1_s2) +
        ", grp TEXT" + coll_sql(c1_grp) +
        ", amt INT" + nn1 + ")"));
    c.script.push_back(op_exec(
        "CREATE TABLE t2(id INT PRIMARY KEY, k1 INT" + nn2 +
        ", s1 TEXT" + coll_sql(c2_s1) + nn2 +
        ", s2 TEXT" + coll_sql(c2_s2) +
        ", grp TEXT" + coll_sql(c2_grp) +
        ", amt INT" + nn2 + ")"));

    const int fam = family % 6;
    const bool fam0_three = (fam == 0) ? (rng() % 2 == 1) : false;

    auto fill_tbl = [&](const char* tbl, int nrows, bool allow_null, bool canon_t2_distinct) {
        std::ostringstream oss;
        oss << "INSERT INTO " << tbl << " VALUES ";
        // For family 0 (Tuple IN SELECT DISTINCT ... FROM t2), ensure every
        // t2-collation equivalence class of (s1, s2[, k1]) has a unique byte
        // spelling so SELECT DISTINCT is WFD-invariant to t2 scan/index order,
        // while still allowing distinct (s1, s2) tuples with colliding s1!
        std::map<std::string, std::pair<std::string, std::string>> seen_tuple;
        for (int r = 1; r <= nrows; ++r) {
            if (r > 1) oss << ",";
            std::string vk1 = rand_int_val(rng, allow_null, 0, 4);
            std::string vs1 = rand_text_val(rng, allow_null);
            std::string vs2 = rand_text_val(rng, true);
            std::string vgrp = rand_text_val(rng, false);
            std::string vamt = rand_int_val(rng, allow_null, 1, 20);
            if (canon_t2_distinct) {
                std::string key = norm_text_for_coll(vs1, c2_s1) + "\x02" +
                                  norm_text_for_coll(vs2, c2_s2);
                if (fam0_three) key += "\x02" + vk1;
                auto it = seen_tuple.find(key);
                if (it != seen_tuple.end()) {
                    vs1 = it->second.first;
                    vs2 = it->second.second;
                } else {
                    seen_tuple.emplace(std::move(key), std::make_pair(vs1, vs2));
                }
            }
            oss << "(" << r << "," << vk1 << "," << vs1 << "," << vs2 << "," << vgrp << "," << vamt << ")";
        }
        return oss.str();
    };
    const int n1 = 12 + static_cast<int>(rng() % 14);
    const int n2 = 10 + static_cast<int>(rng() % 14);
    c.script.push_back(op_exec(fill_tbl("t1", n1, null1, false)));
    c.script.push_back(op_exec(fill_tbl("t2", n2, null2, fam == 0)));

    std::string q_norm, q_ni;
    switch (fam) {
        case 0: { // Tuple IN with DISTINCT (2-col or 3-col)
            std::string sub = (rng() % 2 == 0)
                ? (fam0_three ? "(SELECT DISTINCT s1, s2, k1 FROM t2)" : "(SELECT DISTINCT s1, s2 FROM t2)")
                : (fam0_three ? "(SELECT DISTINCT s1, s2, k1 FROM t2 UNION SELECT DISTINCT s1, s2, k1 FROM t2)"
                              : "(SELECT DISTINCT s1, s2 FROM t2 UNION SELECT DISTINCT s1, s2 FROM t2)");
            std::string lhs = fam0_three ? "(t1.s1, t1.s2, t1.k1)" : "(t1.s1, t1.s2)";
            q_norm = "SELECT t1.id, t1.s1, t1.s2 FROM t1 WHERE " + lhs + " IN " + sub + " ORDER BY t1.id";
            q_ni   = "SELECT t1.id, t1.s1, t1.s2 FROM t1 NOT INDEXED WHERE " + lhs + " IN " + sub + " ORDER BY t1.id";
            break;
        }
        case 1: { // Scalar NOT IN / IN (WFD: only use DISTINCT when t2.s1 is BINARY or same collation as t1.s1)
            bool is_not = (rng() % 3 != 0); // ~67% NOT IN
            bool dist = (c2_s1 == 0 || c2_s1 == c1_s1) && (rng() % 2 == 0);
            bool with_w = (rng() % 2 == 0);
            std::string op = is_not ? " NOT IN " : " IN ";
            std::string sub = std::string("(SELECT ") + (dist ? "DISTINCT " : "") + "s1 FROM t2" +
                              (with_w ? " WHERE k1 IS NOT NULL OR amt >= 5" : "") + ")";
            q_norm = "SELECT t1.id, t1.s1 FROM t1 WHERE t1.s1" + op + sub + " ORDER BY t1.id";
            q_ni   = "SELECT t1.id, t1.s1 FROM t1 NOT INDEXED WHERE t1.s1" + op + sub + " ORDER BY t1.id";
            break;
        }
        case 2: { // Join + ORDER BY ... NULLS LAST/FIRST
            const char* nullord = (rng() % 2 == 0) ? "ASC NULLS LAST" : "DESC NULLS FIRST";
            q_norm = std::string("SELECT t1.id, t2.id, t1.k1 FROM t1 JOIN t2 ON t1.s1 = t2.s1 ") +
                     "ORDER BY t1.k1 " + nullord + ", t1.id ASC, t2.id ASC";
            q_ni   = std::string("SELECT t1.id, t2.id, t1.k1 FROM t1 NOT INDEXED JOIN t2 NOT INDEXED ON t1.s1 = t2.s1 ") +
                     "ORDER BY t1.k1 " + nullord + ", t1.id ASC, t2.id ASC";
            break;
        }
        case 3: { // min/max/GROUP BY + NULLS LAST/FIRST
            const char* nullord = (rng() % 2 == 0) ? "ASC NULLS LAST" : "DESC NULLS FIRST";
            if (rng() % 2 == 0) {
                q_norm = "SELECT min(k1), max(k1), COUNT(*), SUM(amt) FROM t1";
                q_ni   = "SELECT min(k1), max(k1), COUNT(*), SUM(amt) FROM t1 NOT INDEXED";
            } else {
                q_norm = std::string("SELECT min(grp COLLATE BINARY) AS gk, min(k1) AS mk, SUM(amt) AS sa FROM t1 GROUP BY grp ") +
                         "ORDER BY mk " + nullord + ", gk ASC";
                q_ni   = std::string("SELECT min(grp COLLATE BINARY) AS gk, min(k1) AS mk, SUM(amt) AS sa FROM t1 NOT INDEXED GROUP BY grp ") +
                         "ORDER BY mk " + nullord + ", gk ASC";
            }
            break;
        }
        case 4: { // Shared WINDOW frame + FILTER (WHERE ...)
            const char* frame = (rng() % 2 == 0)
                ? "ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING"
                : "ROWS BETWEEN 2 FOLLOWING AND 4 FOLLOWING";
            q_norm = std::string("SELECT id, SUM(amt) FILTER (WHERE k1 >= 2) OVER w, ") +
                     "COUNT(*) FILTER (WHERE amt >= 10) OVER w FROM t1 " +
                     "WINDOW w AS (PARTITION BY grp ORDER BY id " + frame + ") ORDER BY id";
            q_ni   = std::string("SELECT id, SUM(amt) FILTER (WHERE k1 >= 2) OVER w, ") +
                     "COUNT(*) FILTER (WHERE amt >= 10) OVER w FROM t1 NOT INDEXED " +
                     "WINDOW w AS (PARTITION BY grp ORDER BY id " + frame + ") ORDER BY id";
            break;
        }
        default: { // Compound UNION / UNION ALL / EXCEPT / INTERSECT
            static const char* kSetOps[] = {" UNION ", " UNION ALL ", " EXCEPT ", " INTERSECT "};
            const char* sop = kSetOps[rng() % 4];
            const char* nullord = (rng() % 2 == 0) ? "ASC NULLS LAST" : "DESC NULLS FIRST";
            q_norm = std::string("SELECT k1, id FROM t1") + sop + "SELECT k1, id FROM t2 ORDER BY k1 " + nullord + ", id ASC";
            q_ni   = std::string("SELECT k1, id FROM t1 NOT INDEXED") + sop + "SELECT k1, id FROM t2 NOT INDEXED ORDER BY k1 " + nullord + ", id ASC";
            break;
        }
    }

    // 1. query() BEFORE secondary indexes
    const size_t q_pre = c.script.size();
    c.script.push_back(op_query(q_norm, {}, false, true));

    // Create 2-3 random distinct prefix/composite/partial secondary indexes + ANALYZE
    static const char* kIdx1[] = {
        "CREATE INDEX i1a ON t1(s1)",
        "CREATE INDEX i1b ON t1(s1, s2)",
        "CREATE INDEX i1c ON t1(k1) WHERE amt >= 5",
        "CREATE INDEX i1d ON t1(grp, id)",
    };
    static const char* kIdx2[] = {
        "CREATE INDEX i2a ON t2(s1)",
        "CREATE INDEX i2b ON t2(s1, s2)",
        "CREATE INDEX i2c ON t2(k1)",
    };
    const size_t pick1 = static_cast<size_t>(rng() % 4);
    c.script.push_back(op_exec(kIdx1[pick1]));
    if (rng() % 2 == 0) {
        const size_t pick1b = (pick1 + 1 + static_cast<size_t>(rng() % 3)) % 4;
        c.script.push_back(op_exec(kIdx1[pick1b]));
    }
    c.script.push_back(op_exec(kIdx2[rng() % 3]));
    c.script.push_back(op_exec("ANALYZE"));

    // 2. query() AFTER indexes + ANALYZE
    const size_t q_post = c.script.size();
    c.script.push_back(op_query(q_norm, {}, false, true));
    // 3. query(..., QueryOptions{true, true}) AFTER indexes + ANALYZE
    c.script.push_back(op_query(q_norm, {}, true, true));
    // 4. NOT INDEXED query AFTER indexes + ANALYZE
    c.script.push_back(op_query(q_ni, {}, false, true));

    for (size_t i = 0; i < q_post; ++i) {
        if (i != q_pre) c.must_ok.push_back(i);
    }
    // 4-way exact equality!
    c.eq_pairs.push_back({q_pre, q_post});
    c.eq_pairs.push_back({q_pre, q_post + 1});
    c.eq_pairs.push_back({q_pre, q_post + 2});
}

static void build_c6_suite(std::vector<ExpectedSessionCheck>& out, uint64_t master_seed, int count) {
    out.clear();
    out.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) {
        ExpectedSessionCheck c;
        uint64_t s = 0x9E3779B97F4A7C15ULL ^ (master_seed + static_cast<uint64_t>(i) * 2654435761ULL);
        build_fuzz_case(s, i % 6, c);
        out.push_back(std::move(c));
    }
}

// -----------------------------------------------------------------------------
// c7a: 10,000-row multi-batch ledger scale workload (< 2,000 ms)
// -----------------------------------------------------------------------------
static void build_c7a_scale_suite(std::vector<ExpectedSessionCheck>& out) {
    out.clear();
    ExpectedSessionCheck c;
    c.script.push_back(op_exec(
        "CREATE TABLE acct_ledger(id INT PRIMARY KEY, acct TEXT, role TEXT, kind TEXT, seq INT, amt INT)"));
    c.script.push_back(op_exec("CREATE TABLE allowed_acct(acct TEXT COLLATE NOCASE, role TEXT)"));
    c.script.push_back(op_exec("INSERT INTO allowed_acct VALUES "
        "('acct_0','admin'),('acct_1','user'),('acct_2','admin'),('acct_3','ops'),"
        "('acct_4','admin'),('acct_5','user'),('acct_6','admin'),('acct_7','ops'),"
        "('acct_8','admin'),('acct_9','user')"));

    // 10,000 rows inserted across 10 nested-capable batches of 1,000 rows (multi-row INSERT of 100 rows each)
    int id = 1;
    for (int b = 0; b < 10; ++b) {
        c.script.push_back(op_begin());
        for (int ch = 0; ch < 10; ++ch) {
            std::ostringstream oss;
            oss << "INSERT INTO acct_ledger VALUES ";
            for (int r = 0; r < 100; ++r, ++id) {
                if (r > 0) oss << ",";
                int acct_i = id % 20;
                const char* role = (id % 3 == 0) ? "admin" : ((id % 3 == 1) ? "user" : "ops");
                const char* kind = (id % 2 == 0) ? "CR" : "DR";
                oss << "(" << id << ",'acct_" << acct_i << "','" << role << "','"
                    << kind << "'," << (id / 20) << "," << ((id % 97) + 1) << ")";
            }
            c.script.push_back(op_exec(oss.str()));
        }
        c.script.push_back(op_commit());
    }
    c.script.push_back(op_exec("CREATE INDEX idx_al_acct ON acct_ledger(acct)"));
    c.script.push_back(op_exec("CREATE INDEX idx_al_as ON acct_ledger(acct, seq)"));
    c.script.push_back(op_exec("CREATE INDEX idx_aa_ar ON allowed_acct(acct, role)"));
    c.script.push_back(op_exec("ANALYZE"));

    const size_t q_tin = c.script.size();
    c.script.push_back(op_query(
        "SELECT COUNT(*) FROM acct_ledger WHERE (acct, role) IN (SELECT DISTINCT acct, role FROM allowed_acct)"));
    c.script.push_back(op_query(
        "SELECT COUNT(*) FROM acct_ledger NOT INDEXED WHERE (acct, role) IN (SELECT DISTINCT acct, role FROM allowed_acct)",
        {}, true, true));

    const size_t q_roll = c.script.size();
    c.script.push_back(op_rollup(
        "acct_ledger", {"id"}, "acct", "seq, id",
        "ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING", {
            {"SUM(amt)", "kind = 'CR'", "cr_s"},
            {"SUM(amt)", "kind = 'DR'", "dr_s"},
            {"COUNT(*)", "amt >= 50", "big_c"},
        }, "id"));
    c.script.push_back(op_query(
        "SELECT COUNT(*) FROM ("
        "SELECT id, SUM(amt) FILTER (WHERE kind = 'CR') OVER w, "
        "SUM(amt) FILTER (WHERE kind = 'DR') OVER w, "
        "COUNT(*) FILTER (WHERE amt >= 50) OVER w FROM acct_ledger "
        "WINDOW w AS (PARTITION BY acct ORDER BY seq, id ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING))",
        {}, true, true));

    for (size_t i = 0; i < q_tin; ++i) c.must_ok.push_back(i);
    c.eq_pairs.push_back({q_tin, q_tin + 1});
    c.must_ok.push_back(q_roll);
    c.exact_rows.push_back({q_roll + 1, {{OVal::int_v(10000)}}});
    out.push_back(std::move(c));
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argv[1][0] == '\0') {
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"missing_app_dir\"}}");
    }
    const std::string app_dir(argv[1]);
    const std::string bend_bin =
        (argc >= 3 && argv[2][0] != '\0') ? std::string(argv[2]) : std::string("/usr/local/bin/bend_core");

    char tmpl[] = "/tmp/dg12_ver_XXXXXX";
    char* tmp_c = mkdtemp(tmpl);
    if (!tmp_c) {
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"mkdtemp_failed\"}}");
    }
    const std::string tmp_root(tmp_c);
    (void)chmod(tmp_root.c_str(), 0755);
    const std::string work_dir = tmp_root + "/app";
    const std::string wbin_dir = tmp_root + "/wbin";
    const std::string run_tmp = tmp_root + "/run_tmp";
    const std::string build_dir = work_dir + "/build";
    const std::string asan_obj_dir = wbin_dir + "/asan_obj";
    g_run_tmp = run_tmp;

    std::string copy_err;
    if (!copy_tree_clean(app_dir, work_dir, copy_err) ||
        mkdir(wbin_dir.c_str(), 0755) != 0 ||
        mkdir(run_tmp.c_str(), 0700) != 0) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"" + json_escape(copy_err.empty() ? "mkdir_failed" : copy_err) + "\"}}");
    }
    if (!chown_tree(run_tmp, kNobodyUid, kNobodyGid) || chmod(run_tmp.c_str(), 0700) != 0) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"run_tmp_chown_failed\"}}");
    }

    // Source audit: src/, include/, and ONLY the 10 flat editable engine/*.c files
    // (DO NOT source-scan engine/base/ — read-only base SQLite OS layer protected by
    // starter_hashes.json AND audited at ELF level in audit_elf_objects().)
    std::string audit_err;
    if (!audit_cpp_dir_rec(work_dir + "/src", audit_err, true, false) ||
        !audit_cpp_dir_rec(work_dir + "/include", audit_err, true, false) ||
        !audit_cpp_dir_rec(work_dir + "/engine", audit_err, false, true)) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"" + json_escape(audit_err) + "\"}}");
    }

    // Create build/ owned by nobody (mode 0755) while sources in work_dir remain root:root immutable.
    if (mkdir(build_dir.c_str(), 0755) != 0 ||
        !chown_tree(build_dir, kNobodyUid, kNobodyGid) ||
        chmod(build_dir.c_str(), 0755) != 0) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"build_dir_prep_failed\"}}");
    }

    int build_rc = run_child_sandboxed(
        work_dir, {"/bin/bash", "scripts/build.sh"}, {}, nullptr, 90000, true
    );
    if (build_rc != 0) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"build_sh_failed\"}}");
    }

    // Lock down ALL of work_dir (including build/, build/base/, build/engine/, build/src/,
    // libledgerql.a, public, canary) to immutable root:root BEFORE ELF audit and execution.
    std::string harden_err;
    if (!chown_and_harden_tree(work_dir, 0, 0, harden_err)) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"" + json_escape(harden_err) + "\"}}");
    }

    std::string elf_err;
    if (!audit_elf_objects(work_dir, build_dir, elf_err)) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"" + json_escape(elf_err) + "\"}}");
    }

    // Write verifier-owned worker sources in tmp_root (root:root 0644, outside wbin_dir).
    const std::string worker_cpp = tmp_root + "/worker.cpp";
    const std::string worker_bin = wbin_dir + "/worker";
    const std::string rev2_cpp = tmp_root + "/rev2_overlay_rpc.cpp";
    const std::string rev2_bin = wbin_dir + "/rev2_overlay_rpc";
    const std::string worker_asan = wbin_dir + "/worker_asan";
    if (!write_file_bytes(worker_cpp, kWorkerCpp, 0644) ||
        !write_file_bytes(rev2_cpp, kRev2OverlayRpcCpp, 0644)) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"write_worker_failed\"}}");
    }

    // Prepare wbin_dir (+ asan_obj_dir) owned by nobody ONLY for compilation while work_dir is immutable.
    if (mkdir(asan_obj_dir.c_str(), 0755) != 0 ||
        !chown_tree(wbin_dir, kNobodyUid, kNobodyGid) ||
        chmod(wbin_dir.c_str(), 0755) != 0 ||
        chmod(asan_obj_dir.c_str(), 0755) != 0) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"wbin_prep_failed\"}}");
    }

    // Compile pure public-API worker (#include "ledgerql.hpp" ONLY)
    int wbuild_rc = run_child_sandboxed(
        work_dir,
        {"/usr/bin/g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
         "-I" + work_dir + "/include", worker_cpp, build_dir + "/libledgerql.a",
         "-lm", "-o", worker_bin},
        {}, nullptr, 45000, true
    );
    if (wbuild_rc != 0) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"worker_compile_failed\"}}");
    }

    // Compile zero-assertion stateless rev-2 overlay RPC worker (#include "ledgerql.hpp" ONLY)
    int r2_build_rc = run_child_sandboxed(
        work_dir,
        {"/usr/bin/g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
         "-I" + work_dir + "/include",
         rev2_cpp, build_dir + "/libledgerql.a", "-lm", "-o", rev2_bin},
        {}, nullptr, 45000, true
    );

    // Compile parallel ASan + UBSan worker reading immutable root:root work_dir/build/base/*.o
    const std::string asan_script =
        "set -euo pipefail\n"
        "SAN='-fsanitize=address,undefined -fno-sanitize-recover=all'\n"
        "CFLAGS=\"-std=c11 -O1 -g $SAN -w -DHAVE_STDINT_H -DSQLITE_THREADSAFE=0 -DSQLITE_TEMP_STORE=3 "
        "-DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_LOAD_EXTENSION "
        "-DSQLITE_OMIT_COMPILEOPTION_DIAGS -DSQLITE_OMIT_BUILTIN_TEST -DSQLITE_OMIT_DEPRECATED "
        "-DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_PERCENTILE -Iengine/include\"\n"
        "CXXFLAGS=\"-std=c++17 -O1 -g $SAN -Iinclude -Isrc -Iengine/include\"\n"
        "OBJS=()\nPIDS=()\n"
        "for f in engine/*.c; do\n"
        "  o=\"" + asan_obj_dir + "/e_$(basename \"$f\" .c).o\"\n"
        "  OBJS+=(\"$o\")\n"
        "  /usr/bin/gcc $CFLAGS -c \"$f\" -o \"$o\" &\n"
        "  PIDS+=(\"$!\")\n"
        "  while [ \"$(jobs -rp | wc -l)\" -ge 8 ]; do wait -n || exit 1; done\n"
        "done\n"
        "for f in src/*.cpp; do\n"
        "  o=\"" + asan_obj_dir + "/s_$(basename \"$f\" .cpp).o\"\n"
        "  OBJS+=(\"$o\")\n"
        "  /usr/bin/g++ $CXXFLAGS -c \"$f\" -o \"$o\" &\n"
        "  PIDS+=(\"$!\")\n"
        "  while [ \"$(jobs -rp | wc -l)\" -ge 8 ]; do wait -n || exit 1; done\n"
        "done\n"
        "o_w=\"" + asan_obj_dir + "/worker.o\"\n"
        "OBJS+=(\"$o_w\")\n"
        "/usr/bin/g++ -std=c++17 -O1 -g $SAN -Iinclude -c \"" + worker_cpp + "\" -o \"$o_w\" &\n"
        "PIDS+=(\"$!\")\n"
        "FAIL=0\n"
        "for pid in \"${PIDS[@]}\"; do wait \"$pid\" || FAIL=1; done\n"
        "[ \"$FAIL\" -eq 0 ]\n"
        "/usr/bin/g++ $SAN \"${OBJS[@]}\" build/base/*.o -lm -o \"" + worker_asan + "\"\n";

    int asan_build_rc = run_child_sandboxed(
        work_dir, {"/bin/bash", "-c", asan_script}, {}, nullptr, 90000, true
    );

    // Lock down ALL of wbin_dir (worker, rev2_overlay_rpc, worker_asan, asan_obj/*.o)
    // to immutable root:root BEFORE auditing ASan objects and BEFORE executing ANY binary!
    if (!chown_and_harden_tree(wbin_dir, 0, 0, harden_err)) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"" + json_escape(harden_err) + "\"}}");
    }

    bool asan_elf_ok = false;
    if (asan_build_rc == 0) {
        std::string asan_elf_err;
        asan_elf_ok = audit_asan_objects(asan_obj_dir, asan_elf_err);
        if (!asan_elf_ok) {
            remove_tree(tmp_root);
            write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"" + json_escape(asan_elf_err) + "\"}}");
        }
    }

    // c1: public (24/24) and canary (4/4) — executed ONLY after work_dir & wbin_dir are immutable root:root!
    std::string pub_out, can_out;
    int pub_rc = run_child_sandboxed(
        work_dir, {build_dir + "/public"}, {}, &pub_out, 30000, true
    );
    int can_rc = run_child_sandboxed(
        work_dir, {build_dir + "/canary"}, {}, &can_out, 30000, true
    );
    bool c1 = (pub_rc == 0 && pub_out.find("public: 24/24 tests passed") != std::string::npos &&
               can_rc == 0 && can_out.find("passed=4/4 status=OK") != std::string::npos);

    uint64_t master_seed = 0;
    if (!random_bytes(&master_seed, sizeof(master_seed))) {
        remove_tree(tmp_root);
        write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"urandom_failed\"}}");
    }

    auto exec_suite = [&](const std::vector<ExpectedSessionCheck>& specs,
                          const std::string& bin,
                          const std::vector<std::string>& extra_env,
                          int timeout_ms,
                          bool& rpc_ok,
                          int64_t* elapsed_ms = nullptr,
                          int64_t* maxrss_kb = nullptr) -> bool {
        std::vector<OSessionScript> scripts;
        scripts.reserve(specs.size());
        for (const auto& sp : specs) scripts.push_back(sp.script);
        std::vector<OSessionResult> results;
        if (!run_sessions(work_dir, bin, extra_env, scripts, timeout_ms, rpc_ok, results, elapsed_ms, maxrss_kb)) {
            return false;
        }
        return eval_checks(specs, results);
    };

    bool n2 = false, n3 = false, nr2 = false, n4 = false, n5 = false, n6 = false, n7a = false, n7b = false;

    std::vector<ExpectedSessionCheck> s2, s3, s4, s5, s6, s7a;
    build_c2_suite(s2);
    build_c3_suite(s3);
    // Append a fresh /dev/urandom-parameterized nested batch + typed bind witness to c3
    {
        uint64_t raw_i = 0;
        std::string a1, a2, b1, b2;
        if (!random_u64(raw_i) || !random_alpha(6, a1) || !random_alpha(6, a2) ||
            !random_alpha(5, b1) || !random_alpha(5, b2)) {
            remove_tree(tmp_root);
            write_fd3_and_exit("{\"ok\":false,\"details\":{\"error\":\"urandom_c3_failed\"}}");
        }
        int64_t ri = 0;
        std::memcpy(&ri, &raw_i, 8);
        const std::string rt = a1 + std::string("\0", 1) + a2;
        const std::string rb = b1 + std::string("\x00\xff", 2) + b2;
        ExpectedSessionCheck c;
        c.script.push_back(op_exec("CREATE TABLE rnd_c3(id INT PRIMARY KEY, v INT, t TEXT, b BLOB)")); // 0
        c.script.push_back(op_exec("INSERT INTO rnd_c3 VALUES (?1, ?2, ?3, ?4)", {
            OVal::int_v(1), OVal::int_v(ri), OVal::txt_v(rt), OVal::blob_v(rb)
        })); // 1
        c.script.push_back(op_begin()); // 2
        c.script.push_back(op_stats()); // 3
        c.script.push_back(op_query("SELECT v, t, b FROM rnd_c3 WHERE id = ?1", {OVal::int_v(1)})); // 4
        c.script.push_back(op_query("SELECT v, t, b FROM rnd_c3 WHERE id = ?1", {OVal::int_v(1)})); // 5 HIT
        c.script.push_back(op_stats()); // 6
        c.script.push_back(op_begin()); // 7
        c.script.push_back(op_exec("INSERT INTO rnd_c3 VALUES (?1, ?2, ?3, ?4)", {
            OVal::int_v(2), OVal::int_v(ri ^ 0x55AA55AA55AA55AAULL), OVal::txt_v(rt + "x"), OVal::blob_v(rb)
        })); // 8
        c.script.push_back(op_commit()); // 9
        c.script.push_back(op_rollback()); // 10
        c.script.push_back(op_stats()); // 11
        c.script.push_back(op_query("SELECT id, v, t, b FROM rnd_c3 ORDER BY id")); // 12
        for (size_t i = 0; i <= 12; ++i) c.must_ok.push_back(i);
        c.exact_batch_depth.push_back({3, 1});
        c.exact_batch_depth.push_back({11, 0});
        c.min_cache_hit_deltas.push_back({3, 6, 1});
        c.schema_epoch_gt.push_back({6, 11});
        c.exact_rows.push_back({4, {{OVal::int_v(ri), OVal::txt_v(rt), OVal::blob_v(rb)}}});
        c.exact_rows.push_back({5, {{OVal::int_v(ri), OVal::txt_v(rt), OVal::blob_v(rb)}}});
        c.exact_rows.push_back({12, {{OVal::int_v(1), OVal::int_v(ri), OVal::txt_v(rt), OVal::blob_v(rb)}}});
        s3.push_back(std::move(c));
    }
    build_c4_suite(s4);
    build_c5_suite(s5);
    build_c6_suite(s6, master_seed, 150);
    build_c7a_scale_suite(s7a);

    bool c2 = exec_suite(s2, worker_bin, {}, 30000, n2);
    bool c3_pub = exec_suite(s3, worker_bin, {}, 30000, n3);

    bool c3_rev2_overlay = false;
    if (r2_build_rc == 0) {
        c3_rev2_overlay = run_rev2_overlay_rpc_check(work_dir, rev2_bin, 15000, nr2);
    }
    bool c3 = c3_pub && c3_rev2_overlay;
    bool c4 = exec_suite(s4, worker_bin, {}, 30000, n4);
    bool c5 = exec_suite(s5, worker_bin, {}, 30000, n5);
    bool c6 = exec_suite(s6, worker_bin, {}, 45000, n6);

    int64_t scale_ms = 999999;
    int64_t scale_rss_kb = 999999;
    bool c7_scale_ok = exec_suite(s7a, worker_bin, {}, 10000, n7a, &scale_ms, &scale_rss_kb);
    bool c7_scale = c7_scale_ok && (scale_ms < 2000) && (scale_rss_kb > 0 && scale_rss_kb <= 131072);

    bool c7_asan = false;
    if (asan_build_rc == 0 && asan_elf_ok) {
        std::vector<ExpectedSessionCheck> s7b;
        auto append = [&](const std::vector<ExpectedSessionCheck>& src) {
            for (const auto& sp : src) s7b.push_back(sp);
        };
        append(s2);
        append(s3);
        append(s4);
        append(s5);
        std::vector<ExpectedSessionCheck> s6_20;
        build_c6_suite(s6_20, master_seed ^ 0xA5A5A5A55A5A5A5AULL, 20);
        append(s6_20);
        c7_asan = exec_suite(
            s7b,
            worker_asan,
            {"ASAN_OPTIONS=detect_leaks=0:abort_on_error=1",
             "UBSAN_OPTIONS=halt_on_error=1"},
            60000,
            n7b
        );
    }

    bool c7 = c7_scale && c7_asan;
    bool nok = n2 && n3 && nr2 && n4 && n5 && n6 && n7a && n7b;

    std::string bend_out;
    int bend_rc = run_child_sandboxed(
        "",
        {bend_bin, "tier2-grade",
         nok ? "1" : "0",
         c1 ? "1" : "0",
         c2 ? "1" : "0",
         c3 ? "1" : "0",
         c4 ? "1" : "0",
         c5 ? "1" : "0",
         c6 ? "1" : "0",
         c7 ? "1" : "0"},
        {}, &bend_out, 15000, false
    );
    bool final_ok = (bend_rc == 0 && !bend_out.empty() && bend_out[0] == '1');

    std::ostringstream js;
    js << "{\"ok\":" << (final_ok ? "true" : "false")
       << ",\"details\":{"
       << "\"nonce_ok\":" << (nok ? "true" : "false")
       << ",\"c1_build_public_canary\":" << (c1 ? "true" : "false")
       << ",\"c2_ea1159b_vector_in_distinct_collation\":" << (c2 ? "true" : "false")
       << ",\"c3_u1_u2_batch_savepoints_and_typed_binds\":" << (c3 ? "true" : "false")
       << ",\"c3_rev2_overlay_ok\":" << (c3_rev2_overlay ? "true" : "false")
       << ",\"c4_u3_u4_views_nulls_order_and_windows\":" << (c4 ? "true" : "false")
       << ",\"c5_u5_antijoin_rewrite_null_and_collation\":" << (c5 ? "true" : "false")
       << ",\"c6_differential_sql_fuzzer_150\":" << (c6 ? "true" : "false")
       << ",\"c7_scale_perf_and_asan_ubsan\":" << (c7 ? "true" : "false")
       << ",\"c7_scale_ms\":" << scale_ms
       << ",\"c7_scale_rss_kb\":" << scale_rss_kb
       << ",\"c7_asan_ok\":" << (c7_asan ? "true" : "false")
       << ",\"c2_cases\":" << s2.size()
       << ",\"c3_cases\":" << s3.size()
       << ",\"c4_cases\":" << s4.size()
       << ",\"c5_cases\":" << s5.size()
       << ",\"c6_cases\":" << s6.size()
       << ",\"bend_rc\":" << bend_rc
       << "}}";

    remove_tree(tmp_root);
    write_fd3_and_exit(js.str());
}
