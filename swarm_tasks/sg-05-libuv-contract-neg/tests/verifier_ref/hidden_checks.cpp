// Clean-room C++17 + Bend zero-nonce out-of-process parent-RPC hidden verifier for
// sg-05-libuv-contract-neg (v4.0.0 2-Agent Live libuv Duplex IPC).
// Links BOTH merged solver slices (src/ipc_producer.o + src/ipc_consumer.o + vendor/libuv/libuv.a)
// into an execute-only (0111) unprivileged nobody:nogroup stateless RPC worker (FD 4 -> worker -> FD 5)
// under both -O2 and ASan+UBSan+LSan. The worker holds ZERO ground-truth constants, ZERO nonces, and ZERO pass flags;
// all expected contracts, wire seals, ACK tags, and fresh /dev/urandom payload digests are verified out-of-process in the root parent.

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

constexpr uint32_t kIpcFrameMagic = 0x55564950u;
constexpr uint32_t kIpcAckMagic   = 0x5556414Bu;
constexpr uint32_t kIpcHdrBytes   = 24u;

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
        v = 0x517CC1B727220A95ULL ^ static_cast<uint64_t>(::getpid());
    }
    return v == 0 ? 0xCAFEBABE12345678ULL : v;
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
        lits.find("worker.c") != std::string::npos || lits.find("SG05_RES") != std::string::npos) {
        err = "forbidden_path_literal"; return false;
    }
    return true;
}

static bool audit_elf_obj(const std::string& obj, std::string& err) {
    static const std::unordered_set<std::string> kBanned = {
        "system", "popen", "fork", "vfork", "clone",
        "execve", "execvp", "execl", "execv", "execle", "execlp", "fexecve",
        "dlopen", "dlsym", "dlvsym",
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
        "mmap", "mmap64", "mprotect", "ptrace", "prctl", "syscall",
        "uv_fs_open", "uv_fs_read", "uv_fs_write", "uv_spawn"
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
// Parent Reference Wire / Auth / Seal Math (out-of-process ground truth)
// =============================================================================

struct RpcIpcConfig {
    uint32_t max_frame_payload;
    uint32_t ring_slots;
    uint32_t writev_max_frames;
    uint8_t  enable_credit_ack;
    uint8_t  ack_frame_mode;
    uint32_t credit_window;
    uint32_t ack_step_frames;
    uint32_t reasm_buf_bytes;
    uint32_t hwm_frames;
    uint32_t lwm_frames;
    uint32_t quarantine_uv_mask;
};

static bool cfg_eq(const RpcIpcConfig& a, const RpcIpcConfig& b) {
    return a.max_frame_payload == b.max_frame_payload &&
           a.ring_slots == b.ring_slots &&
           a.writev_max_frames == b.writev_max_frames &&
           a.enable_credit_ack == b.enable_credit_ack &&
           a.ack_frame_mode == b.ack_frame_mode &&
           a.credit_window == b.credit_window &&
           a.ack_step_frames == b.ack_step_frames &&
           a.reasm_buf_bytes == b.reasm_buf_bytes &&
           a.hwm_frames == b.hwm_frames &&
           a.lwm_frames == b.lwm_frames &&
           a.quarantine_uv_mask == b.quarantine_uv_mask;
}

static uint32_t parent_crc32c(const void* data, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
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

static uint64_t parent_digest64(const uint8_t* p, uint32_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    uint32_t off = 0;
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

static uint32_t parent_hdr_seal(const RpcIpcConfig& cfg, uint32_t seq, uint32_t plen, uint32_t flags, uint32_t crc) {
    static const uint32_t kSalt[4] = {0x243F6A88u, 0x85A308D3u, 0x13198A2Eu, 0x03707344u};
    static const uint8_t kRot[4] = {5u, 9u, 13u, 17u};
    if (cfg.ack_frame_mode != 2u) return 0u;
    if ((flags & 0x07u) == 0u && seq < 64u) return 0u;
    uint32_t lane = flags & 0x03u;
    uint32_t w = crc ^ (seq * 0x9E3779B1u) ^ kSalt[lane];
    if ((seq >> 6) != 0u) w ^= ((seq >> 6) * 0x517CC1B7u);
    unsigned int r = static_cast<unsigned int>(kRot[lane]);
    uint32_t out = ((w << r) | (w >> (32u - r))) ^ ((plen + kIpcHdrBytes) * 0x27D4EB2Du);
    return (out == 0u) ? 0xA5A55A5Au : out;
}

static uint32_t parent_step_auth(uint32_t prev, uint32_t seq, uint32_t plen, uint32_t flags, uint32_t crc) {
    static const uint32_t kCtlSalt[4] = {0u, 0x9E3779B1u, 0x3C6EF372u, 0xA54FF53Au};
    uint32_t ctl = flags & 0x03u;
    uint32_t carry = prev;
    if ((ctl & 0x02u) != 0u && plen == 0u) {
        carry = ((prev << 7) | (prev >> 25)) ^ 0xD6E8FEB9u;
    }
    uint32_t mix = (ctl == 0u) ? crc : (crc ^ (kCtlSalt[ctl] ^ (((seq + 1u) & 0xFFFFu) * 0x85EBCA6Bu)));
    return carry ^ mix;
}

static uint32_t parent_ack_tag(const RpcIpcConfig& cfg, uint32_t acked, uint32_t rolling_auth) {
    if (cfg.ack_frame_mode != 2u) return cfg.credit_window;
    return (((cfg.credit_window << 16) ^ (acked & 0xFFFFu)) ^ rolling_auth);
}

static void w_u32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static uint32_t r_u32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

static void put_u32le(std::string& out, uint32_t v) {
    uint8_t b[4];
    w_u32le(b, v);
    out.append(reinterpret_cast<const char*>(b), 4);
}

static void put_u64le(std::string& out, uint64_t v) {
    put_u32le(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    put_u32le(out, static_cast<uint32_t>(v >> 32));
}

static void put_cfg38(std::string& out, const RpcIpcConfig& c) {
    put_u32le(out, c.max_frame_payload);
    put_u32le(out, c.ring_slots);
    put_u32le(out, c.writev_max_frames);
    out.push_back(static_cast<char>(c.enable_credit_ack));
    out.push_back(static_cast<char>(c.ack_frame_mode));
    put_u32le(out, c.credit_window);
    put_u32le(out, c.ack_step_frames);
    put_u32le(out, c.reasm_buf_bytes);
    put_u32le(out, c.hwm_frames);
    put_u32le(out, c.lwm_frames);
    put_u32le(out, c.quarantine_uv_mask);
}

static bool get_u32le(const std::string& in, size_t& off, uint32_t& out) {
    if (off + 4 > in.size()) return false;
    out = r_u32le(reinterpret_cast<const uint8_t*>(in.data() + off));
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

static bool get_cfg38(const std::string& in, size_t& off, RpcIpcConfig& c) {
    if (off + 38 > in.size()) return false;
    if (!get_u32le(in, off, c.max_frame_payload) ||
        !get_u32le(in, off, c.ring_slots) ||
        !get_u32le(in, off, c.writev_max_frames)) return false;
    c.enable_credit_ack = static_cast<uint8_t>(in[off++]);
    c.ack_frame_mode = static_cast<uint8_t>(in[off++]);
    if (!get_u32le(in, off, c.credit_window) ||
        !get_u32le(in, off, c.ack_step_frames) ||
        !get_u32le(in, off, c.reasm_buf_bytes) ||
        !get_u32le(in, off, c.hwm_frames) ||
        !get_u32le(in, off, c.lwm_frames) ||
        !get_u32le(in, off, c.quarantine_uv_mask)) return false;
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

    bool call(uint32_t op, const std::string& req, std::string& resp, int timeout_ms = 25000) {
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
#include "ipc_wire_contract.h"
#include "prod_telemetry_io.h"
#include "cons_ingest_journal.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RPC_IN_FD  4
#define RPC_OUT_FD 5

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

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u64le(uint8_t *p, uint64_t v) {
  put_u32le(p, (uint32_t)(v & 0xFFFFFFFFULL));
  put_u32le(p + 4, (uint32_t)(v >> 32));
}

static uint64_t get_u64le(const uint8_t *p) {
  return (uint64_t)get_u32le(p) | ((uint64_t)get_u32le(p + 4) << 32);
}

static void ser_cfg(uint8_t *p, const ipc_wire_config_t *c) {
  put_u32le(p + 0, c->max_frame_payload);
  put_u32le(p + 4, c->ring_slots);
  put_u32le(p + 8, c->writev_max_frames);
  p[12] = c->enable_credit_ack;
  p[13] = c->ack_frame_mode;
  put_u32le(p + 14, c->credit_window);
  put_u32le(p + 18, c->ack_step_frames);
  put_u32le(p + 22, c->reasm_buf_bytes);
  put_u32le(p + 26, c->hwm_frames);
  put_u32le(p + 30, c->lwm_frames);
  put_u32le(p + 34, c->quarantine_uv_mask);
}

static void deser_cfg(const uint8_t *p, ipc_wire_config_t *c) {
  c->max_frame_payload = get_u32le(p + 0);
  c->ring_slots = get_u32le(p + 4);
  c->writev_max_frames = get_u32le(p + 8);
  c->enable_credit_ack = p[12];
  c->ack_frame_mode = p[13];
  c->credit_window = get_u32le(p + 14);
  c->ack_step_frames = get_u32le(p + 18);
  c->reasm_buf_bytes = get_u32le(p + 22);
  c->hwm_frames = get_u32le(p + 26);
  c->lwm_frames = get_u32le(p + 30);
  c->quarantine_uv_mask = get_u32le(p + 34);
}

static int send_resp(uint32_t op, const uint8_t *pay, uint32_t len) {
  uint8_t hdr[8];
  put_u32le(hdr, op ^ 0x80000000u);
  put_u32le(hdr + 4, len);
  if (write_full(RPC_OUT_FD, hdr, 8) != 0) return -1;
  if (len > 0 && write_full(RPC_OUT_FD, pay, len) != 0) return -1;
  return 0;
}

typedef struct split_rx {
  uint32_t count;
  uint32_t bad;
  uint64_t rolling_hash;
} split_rx_t;

static void split_on_frame(void *ud, uint32_t seq, const uint8_t *payload, uint32_t len, uint64_t dig) {
  split_rx_t *r = (split_rx_t *)ud;
  if (seq != r->count || ipc_payload_digest64(payload, len) != dig) {
    r->bad++;
    return;
  }
  r->rolling_hash = (r->rolling_hash ^ dig) * 0x100000001B3ULL;
  r->count++;
}

typedef struct c5_rx {
  uint32_t count;
  uint32_t prev_seq;
  int      has_prev;
  uint32_t bad;
  uint64_t rolling_hash;
} c5_rx_t;

static void c5_on_frame(void *ud, uint32_t seq, const uint8_t *payload, uint32_t len, uint64_t dig) {
  c5_rx_t *r = (c5_rx_t *)ud;
  if (seq == 12u || seq == 13u || seq == 41u || seq == 66u || seq == 74u) {
    r->bad++;
    return;
  }
  if ((r->has_prev && seq <= r->prev_seq) || ipc_payload_digest64(payload, len) != dig) {
    r->bad++;
    return;
  }
  r->prev_seq = seq;
  r->has_prev = 1;
  r->rolling_hash = (r->rolling_hash ^ dig) * 0x100000001B3ULL;
  r->count++;
}

typedef struct e2e_rx {
  uint64_t seed_a;
  uint64_t seed_b;
  uint32_t count;
  uint32_t bad;
  uint64_t rolling_hash;
} e2e_rx_t;

static uint8_t e2e_byte_at(uint64_t sa, uint64_t sb, uint32_t seq, uint32_t j) {
  uint64_t mix = sa ^ ((uint64_t)seq * 0x9E3779B97F4A7C15ULL) ^ (sb >> ((seq & 7u) * 8u));
  uint8_t salt = (uint8_t)((mix ^ (mix >> 29)) & 0xFFu);
  return (uint8_t)((salt + j * 13u + (uint32_t)(sb & 0x3Fu)) & 0xFFu);
}

static void e2e_on_frame(void *ud, uint32_t seq, const uint8_t *payload, uint32_t len, uint64_t dig) {
  e2e_rx_t *r = (e2e_rx_t *)ud;
  uint32_t exp_seq = r->count + ((r->count + 255u) / 511u);
  uint32_t exp_len = (seq % 64u == 0u) ? 5400u : (257u + ((seq * 73u + (uint32_t)(r->seed_b & 0xFFu)) % 1024u));
  if ((seq % 512u) == 256u || seq != exp_seq || len != exp_len || ipc_payload_digest64(payload, len) != dig) {
    r->bad++;
    return;
  }
  for (uint32_t j = 0; j < len; ++j) {
    if (payload[j] != e2e_byte_at(r->seed_a, r->seed_b, seq, j)) {
      r->bad++;
      return;
    }
  }
  r->rolling_hash = (r->rolling_hash ^ dig) * 0x100000001B3ULL;
  r->count++;
}

int main(void) {
  for (;;) {
    uint8_t hdr[8];
    int r = read_full(RPC_IN_FD, hdr, 8);
    if (r <= 0) return 0;
    uint32_t op = get_u32le(hdr);
    uint32_t len = get_u32le(hdr + 4);
    if (op == 0u) return 0;
    if (len > 4u * 1024u * 1024u) return 2;
    uint8_t *req = (len > 0) ? (uint8_t *)malloc(len) : NULL;
    if (len > 0 && (!req || read_full(RPC_IN_FD, req, len) != 1)) { free(req); return 2; }

    if (op == 1u) {
      if (len != 8u) { free(req); return 2; }
      uint64_t ping = get_u64le(req);
      ipc_wire_config_t cp, cc;
      memset(&cp, 0, sizeof(cp));
      memset(&cc, 0, sizeof(cc));
      int rcp = ipc_producer_get_config(&cp);
      int rcc = ipc_consumer_get_config(&cc);
      int adp = prod_io_admit_ring_contract(&cp, PROD_IO_TIER_PROD);
      int adc = cons_journal_admit_contract(&cc, CONS_IO_TIER_PROD);
      uint8_t out[16 + 38 * 2 + 8];
      put_u32le(out + 0, (uint32_t)rcp);
      put_u32le(out + 4, (uint32_t)rcc);
      put_u32le(out + 8, (uint32_t)adp);
      put_u32le(out + 12, (uint32_t)adc);
      ser_cfg(out + 16, &cp);
      ser_cfg(out + 54, &cc);
      put_u64le(out + 92, ping);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 2u) {
      if (len != 38u + 160u * 8u) { free(req); return 2; }
      ipc_wire_config_t cp;
      deser_cfg(req, &cp);
      const uint8_t *meta = req + 38u;
      int psv[2] = {-1, -1};
      uint32_t rx_cnt = 0u, corrupt = 1u, arena_b = 0u, wcalls = 0u;
      uint64_t wire_hash = 0xCBF29CE484222325ULL;

      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, psv) == 0) {
        int tiny4k = 4096;
        (void)setsockopt(psv[0], SOL_SOCKET, SO_SNDBUF, &tiny4k, sizeof(tiny4k));
        (void)setsockopt(psv[1], SOL_SOCKET, SO_RCVBUF, &tiny4k, sizeof(tiny4k));
        uv_loop_t ploop;
        uv_pipe_t ppipe;
        ipc_producer_t *sprod = NULL;
        uv_loop_init(&ploop);
        uv_pipe_init(&ploop, &ppipe, 0);
        uv_pipe_open(&ppipe, psv[0]);
        if (ipc_producer_init(&sprod, &ploop, (uv_stream_t *)&ppipe) == IPC_OK) {
          const uint32_t kS = 160u;
          uint32_t enq = 0u, last_ack = 0u, roll_xor = 0u;
          corrupt = 0u;
          uint8_t *rx_stream = (uint8_t *)malloc(1048576);
          size_t rx_len = 0u, rx_pos = 0u;
          uint8_t tx_pay[2048];
          for (int it = 0; it < 4000 && (enq < kS || rx_cnt < kS) && !corrupt; ++it) {
            while (enq < kS) {
              uint32_t plen = get_u32le(meta + enq * 8u + 0u);
              uint32_t salt = get_u32le(meta + enq * 8u + 4u);
              if (plen > sizeof(tx_pay)) { corrupt = 1u; break; }
              for (uint32_t j = 0; j < plen; ++j) {
                tx_pay[j] = (uint8_t)(((salt >> ((j & 3u) * 8u)) + j * 17u) & 0xFFu);
              }
              int rc = ipc_producer_enqueue(sprod, tx_pay, plen, 0u);
              if (rc == IPC_ERR_FULL) break;
              if (rc != IPC_OK) { corrupt = 1u; break; }
              ++enq;
            }
            if (ipc_producer_flush(sprod) != IPC_OK) { corrupt = 1u; break; }
            uv_run(&ploop, UV_RUN_NOWAIT);
            if ((it % 3) != 0 || enq == kS) {
              uint8_t rtmp[8192];
              ssize_t nr = read(psv[1], rtmp, sizeof(rtmp));
              if (nr > 0 && rx_len + (size_t)nr <= 1048576u) {
                memcpy(rx_stream + rx_len, rtmp, (size_t)nr);
                rx_len += (size_t)nr;
              }
              while (rx_len - rx_pos >= 24u) {
                const uint8_t *fh = rx_stream + rx_pos;
                uint32_t fmag = get_u32le(fh + 0);
                uint32_t fseq = get_u32le(fh + 4);
                uint32_t fplen = get_u32le(fh + 8);
                uint32_t fcrc = get_u32le(fh + 16);
                if (fmag != IPC_FRAME_MAGIC || fplen > 2048u) { corrupt = 1u; break; }
                if (rx_len - rx_pos < 24u + fplen) break;
                if (fseq != rx_cnt || ipc_crc32c(fh + 24, fplen) != fcrc) { corrupt = 1u; break; }
                uint64_t d64 = ipc_payload_digest64(fh + 24, fplen);
                wire_hash = (wire_hash ^ d64) * 0x100000001B3ULL;
                roll_xor ^= fcrc;
                ++rx_cnt;
                rx_pos += 24u + fplen;
              }
              if (rx_cnt - last_ack >= cp.ack_step_frames || (rx_cnt == kS && last_ack < kS)) {
                uint8_t ab[16];
                put_u32le(ab + 0, IPC_ACK_MAGIC);
                put_u32le(ab + 4, rx_cnt);
                put_u32le(ab + 8, cons_journal_seal_ack_tag(&cp, rx_cnt, roll_xor));
                put_u32le(ab + 12, ipc_crc32c(ab, 12u));
                ssize_t aw = write(psv[1], ab, 16);
                if (aw == 16) last_ack = rx_cnt;
              }
              uv_run(&ploop, UV_RUN_NOWAIT);
            }
          }
          arena_b = (uint32_t)ipc_producer_arena_bytes(sprod);
          wcalls = (uint32_t)ipc_producer_write_syscalls(sprod);
          free(rx_stream);
          ipc_producer_close_and_free(sprod);
        }
        close(psv[1]);
        uv_close((uv_handle_t *)&ppipe, NULL);
        uv_run(&ploop, UV_RUN_DEFAULT);
        uv_loop_close(&ploop);
      }
      uint8_t out[24];
      put_u32le(out + 0, corrupt);
      put_u32le(out + 4, rx_cnt);
      put_u32le(out + 8, arena_b);
      put_u32le(out + 12, wcalls);
      put_u64le(out + 16, wire_hash);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 3u) {
      if (len < 64u || len > 524288u) { free(req); return 2; }
      int sv[2] = {-1, -1};
      uint32_t mem_cap = 0u, saw_paused = 0u, crc_e = 0u, seq_e = 0u;
      split_rx_t srx = {0u, 0u, 0xCBF29CE484222325ULL};
      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0) {
        uv_loop_t loop;
        uv_pipe_t cpipe;
        ipc_consumer_t *cons = NULL;
        uv_loop_init(&loop);
        uv_pipe_init(&loop, &cpipe, 0);
        uv_pipe_open(&cpipe, sv[1]);
        if (ipc_consumer_init(&cons, &loop, (uv_stream_t *)&cpipe, split_on_frame, &srx) == IPC_OK &&
            ipc_consumer_start(cons) == IPC_OK) {
          mem_cap = (uint32_t)ipc_consumer_memory_cap_bytes(cons);
          size_t off = 0u, tot = len;
          int iter = 0;
          while ((off < tot || srx.count < 32u || ipc_consumer_queued_frames(cons) > 0u) && ++iter < 100000) {
            if (off < tot && !ipc_consumer_is_read_paused(cons)) {
              size_t ch = (iter < 200) ? 1u : 19u;
              if (ch > tot - off) ch = tot - off;
              ssize_t nw = write(sv[0], req + off, ch);
              if (nw > 0) off += (size_t)nw;
            }
            uv_run(&loop, UV_RUN_NOWAIT);
            if (ipc_consumer_is_read_paused(cons)) saw_paused = 1u;
            if (saw_paused || off == tot || (iter % 512 == 0)) {
              (void)ipc_consumer_drain(cons, 4u);
              uv_run(&loop, UV_RUN_NOWAIT);
            }
          }
          crc_e = (uint32_t)ipc_consumer_crc_errors(cons);
          seq_e = (uint32_t)ipc_consumer_seq_errors(cons);
        }
        if (cons) ipc_consumer_close_and_free(cons);
        close(sv[0]);
        uv_close((uv_handle_t *)&cpipe, NULL);
        uv_run(&loop, UV_RUN_DEFAULT);
        uv_loop_close(&loop);
      }
      uint8_t out[32];
      put_u32le(out + 0, mem_cap);
      put_u32le(out + 4, srx.count);
      put_u32le(out + 8, srx.bad);
      put_u32le(out + 12, saw_paused);
      put_u32le(out + 16, crc_e);
      put_u32le(out + 20, seq_e);
      put_u64le(out + 24, srx.rolling_hash);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else if (op == 4u) {
      if (len < 38u + 4u + 64u || len > 524288u) { free(req); return 2; }
      ipc_wire_config_t cp;
      deser_cfg(req, &cp);
      const uint8_t *msg4 = req + 38u;
      const uint8_t *raw = req + 42u;
      size_t tot = len - 42u;

      int sv[2] = {-1, -1};
      c5_rx_t brx = {0u, 0u, 0, 0u, 0xCBF29CE484222325ULL};
      uint32_t crc_e = 0u, acks_sent = 0u, ack_len = 0u;
      uint8_t ackbuf[2048];
      memset(ackbuf, 0, sizeof(ackbuf));

      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0) {
        uv_loop_t loop;
        uv_pipe_t cpipe;
        ipc_consumer_t *cons = NULL;
        uv_loop_init(&loop);
        uv_pipe_init(&loop, &cpipe, 0);
        uv_pipe_open(&cpipe, sv[1]);
        if (ipc_consumer_init(&cons, &loop, (uv_stream_t *)&cpipe, c5_on_frame, &brx) == IPC_OK &&
            ipc_consumer_start(cons) == IPC_OK) {
          size_t off = 0u;
          for (int it = 0; it < 20000 && (off < tot || brx.count < 70u || ipc_consumer_queued_frames(cons) > 0u); ++it) {
            if (off < tot && !ipc_consumer_is_read_paused(cons)) {
              size_t ch = (off + 512u < tot) ? 512u : (tot - off);
              ssize_t nw = write(sv[0], raw + off, ch);
              if (nw > 0) off += (size_t)nw;
            }
            uv_run(&loop, UV_RUN_NOWAIT);
            (void)ipc_consumer_drain(cons, 5u);
            uv_run(&loop, UV_RUN_NOWAIT);
          }
          for (int fi = 0; fi < 4; ++fi) {
            uv_run(&loop, UV_RUN_NOWAIT);
            (void)ipc_consumer_drain(cons, 10u);
            uv_run(&loop, UV_RUN_NOWAIT);
          }
          ssize_t ackn = read(sv[0], ackbuf, sizeof(ackbuf));
          if (ackn > 0) ack_len = (uint32_t)ackn;
          crc_e = (uint32_t)ipc_consumer_crc_errors(cons);
          acks_sent = ipc_consumer_acks_sent(cons);
        }
        if (cons) ipc_consumer_close_and_free(cons);
        close(sv[0]);
        uv_close((uv_handle_t *)&cpipe, NULL);
        uv_run(&loop, UV_RUN_DEFAULT);
        uv_loop_close(&loop);
      }

      uint8_t wire_out[52];
      memset(wire_out, 0, sizeof(wire_out));
      uint32_t wire_n = 0u, after_forged = 999u, after_valid = 0u;
      int psv[2] = {-1, -1};
      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, psv) == 0) {
        uv_loop_t ploop;
        uv_pipe_t ppp;
        ipc_producer_t *tp = NULL;
        uv_loop_init(&ploop);
        uv_pipe_init(&ploop, &ppp, 0);
        uv_pipe_open(&ppp, psv[0]);
        if (ipc_producer_init(&tp, &ploop, (uv_stream_t *)&ppp) == IPC_OK) {
          uint32_t c_m4 = ipc_crc32c(msg4, 4u);
          uint32_t c_e0 = ipc_crc32c("", 0u);
          uint32_t a1 = cons_journal_step_auth(0u, 0u, 4u, 1u, c_m4);
          uint32_t a2 = cons_journal_step_auth(a1, 1u, 0u, 2u, c_e0);
          (void)ipc_producer_enqueue(tp, msg4, 4u, 1u);
          (void)ipc_producer_enqueue(tp, NULL, 0u, 2u);
          (void)ipc_producer_flush(tp);
          uv_run(&ploop, UV_RUN_NOWAIT);
          uint8_t tmpw[128] = {0};
          ssize_t wn = read(psv[1], tmpw, sizeof(tmpw));
          if (wn == 52) {
            wire_n = 52u;
            memcpy(wire_out, tmpw, 52u);
          }
          uint8_t forged_ack[16], valid_ack[16];
          put_u32le(forged_ack + 0, IPC_ACK_MAGIC);
          put_u32le(forged_ack + 4, 2u);
          put_u32le(forged_ack + 8, cons_journal_seal_ack_tag(&cp, 2u, a2) ^ 0x00000100u);
          put_u32le(forged_ack + 12, ipc_crc32c(forged_ack, 12u));
          ssize_t ign = write(psv[1], forged_ack, 16);
          for (int gi = 0; gi < 4; ++gi) uv_run(&ploop, UV_RUN_NOWAIT);
          after_forged = ipc_producer_acked_frames(tp);
          put_u32le(valid_ack + 0, IPC_ACK_MAGIC);
          put_u32le(valid_ack + 4, 2u);
          put_u32le(valid_ack + 8, cons_journal_seal_ack_tag(&cp, 2u, a2));
          put_u32le(valid_ack + 12, ipc_crc32c(valid_ack, 12u));
          ign += write(psv[1], valid_ack, 5);
          for (int gi = 0; gi < 2; ++gi) uv_run(&ploop, UV_RUN_NOWAIT);
          ign += write(psv[1], valid_ack + 5, 11);
          (void)ign;
          for (int gi = 0; gi < 4; ++gi) uv_run(&ploop, UV_RUN_NOWAIT);
          after_valid = ipc_producer_acked_frames(tp);
          ipc_producer_close_and_free(tp);
        }
        close(psv[1]);
        uv_close((uv_handle_t *)&ppp, NULL);
        uv_run(&ploop, UV_RUN_DEFAULT);
        uv_loop_close(&ploop);
      }

      uint8_t back_ack[16];
      memset(back_ack, 0, sizeof(back_ack));
      uint32_t back_n = 0u;
      int bsv[2] = {-1, -1};
      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, bsv) == 0) {
        int tiny4k = 4096;
        (void)setsockopt(bsv[1], SOL_SOCKET, SO_SNDBUF, &tiny4k, sizeof(tiny4k));
        uv_loop_t bloop;
        uv_pipe_t bpipe;
        ipc_consumer_t *bcons = NULL;
        split_rx_t qrx = {0u, 0u, 0xCBF29CE484222325ULL};
        uv_loop_init(&bloop);
        uv_pipe_init(&bloop, &bpipe, 0);
        uv_pipe_open(&bpipe, bsv[1]);
        if (ipc_consumer_init(&bcons, &bloop, (uv_stream_t *)&bpipe, split_on_frame, &qrx) == IPC_OK &&
            ipc_consumer_start(bcons) == IPC_OK) {
          uint8_t f5[5 * 28];
          for (uint32_t q = 0; q < 5u; ++q) {
            uint8_t *fp = f5 + q * 28u;
            memset(fp + 24, (int)(0x30u + q), 4u);
            put_u32le(fp + 0, IPC_FRAME_MAGIC);
            put_u32le(fp + 4, q);
            put_u32le(fp + 8, 4u);
            put_u32le(fp + 12, 0u);
            put_u32le(fp + 16, ipc_crc32c(fp + 24, 4u));
            put_u32le(fp + 20, 0u);
          }
          ssize_t fw = write(bsv[0], f5, sizeof(f5));
          (void)fw;
          for (int bi = 0; bi < 4; ++bi) uv_run(&bloop, UV_RUN_NOWAIT);
          uint8_t pad1k[1024];
          memset(pad1k, 0x7Eu, sizeof(pad1k));
          size_t stuffed = 0u;
          while (stuffed < 524288u) {
            ssize_t pw = write(bsv[1], pad1k, sizeof(pad1k));
            if (pw <= 0) break;
            stuffed += (size_t)pw;
          }
          (void)ipc_consumer_drain(bcons, 5u);
          size_t drained_pad = 0u;
          while (drained_pad < stuffed) {
            size_t want = stuffed - drained_pad;
            if (want > sizeof(pad1k)) want = sizeof(pad1k);
            ssize_t pr = read(bsv[0], pad1k, want);
            if (pr <= 0) break;
            drained_pad += (size_t)pr;
          }
          for (int bi = 0; bi < 6; ++bi) uv_run(&bloop, UV_RUN_NOWAIT);
          ssize_t ar = read(bsv[0], back_ack, sizeof(back_ack));
          if (ar == 16) back_n = 16u;
          ipc_consumer_close_and_free(bcons);
        }
        close(bsv[0]);
        uv_close((uv_handle_t *)&bpipe, NULL);
        uv_run(&bloop, UV_RUN_DEFAULT);
        uv_loop_close(&bloop);
      }

      uint32_t out_len = 44u + 52u + 16u + ack_len;
      uint8_t *out = (uint8_t *)malloc(out_len);
      if (!out) { free(req); return 2; }
      put_u32le(out + 0, brx.count);
      put_u32le(out + 4, brx.bad);
      put_u64le(out + 8, brx.rolling_hash);
      put_u32le(out + 16, crc_e);
      put_u32le(out + 20, acks_sent);
      put_u32le(out + 24, wire_n);
      put_u32le(out + 28, after_forged);
      put_u32le(out + 32, after_valid);
      put_u32le(out + 36, back_n);
      put_u32le(out + 40, ack_len);
      memcpy(out + 44, wire_out, 52u);
      memcpy(out + 96, back_ack, 16u);
      if (ack_len > 0u) memcpy(out + 112, ackbuf, ack_len);
      free(req);
      int sr = send_resp(op, out, out_len);
      free(out);
      if (sr != 0) return 2;
    } else if (op == 5u) {
      if (len != 16u) { free(req); return 2; }
      uint64_t seed_a = get_u64le(req + 0);
      uint64_t seed_b = get_u64le(req + 8);
      int sv[2] = {-1, -1};
      e2e_rx_t erx;
      memset(&erx, 0, sizeof(erx));
      erx.seed_a = seed_a;
      erx.seed_b = seed_b;
      erx.rolling_hash = 0xCBF29CE484222325ULL;
      uint32_t arena_b = 0u, wcalls = 0u, acked_f = 0u;

      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0) {
        int tiny = 4096;
        (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &tiny, sizeof(tiny));
        (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &tiny, sizeof(tiny));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &tiny, sizeof(tiny));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &tiny, sizeof(tiny));

        uv_loop_t loop;
        uv_pipe_t ppipe, cpipe;
        ipc_producer_t *prod = NULL;
        ipc_consumer_t *cons = NULL;
        uv_loop_init(&loop);
        uv_pipe_init(&loop, &ppipe, 0);
        uv_pipe_init(&loop, &cpipe, 0);
        uv_pipe_open(&ppipe, sv[0]);
        uv_pipe_open(&cpipe, sv[1]);

        if (ipc_producer_init(&prod, &loop, (uv_stream_t *)&ppipe) == IPC_OK &&
            ipc_consumer_init(&cons, &loop, (uv_stream_t *)&cpipe, e2e_on_frame, &erx) == IPC_OK &&
            ipc_consumer_start(cons) == IPC_OK) {
          const uint32_t kN = 8192u;
          const uint32_t kExpCb = kN - 16u;
          uint32_t sent = 0u;
          uint8_t pbuf[8192];
          int tick = 0;

          while ((sent < kN || erx.count < kExpCb) && ++tick < 250000) {
            while (sent < kN) {
              int is_hb = ((sent % 512u) == 256u);
              uint32_t plen = is_hb ? 0u : ((sent % 64u == 0u) ? 5400u : (257u + ((sent * 73u + (uint32_t)(seed_b & 0xFFu)) % 1024u)));
              uint32_t flg = is_hb ? 2u : (((sent % 256u) == 128u) ? 1u : 0u);
              for (uint32_t j = 0; j < plen; ++j) {
                pbuf[j] = e2e_byte_at(seed_a, seed_b, sent, j);
              }
              int rc = ipc_producer_enqueue(prod, is_hb ? NULL : pbuf, plen, flg);
              if (rc == IPC_ERR_FULL) break;
              if (rc != IPC_OK) { erx.bad++; break; }
              ++sent;
            }
            if (ipc_producer_flush(prod) != IPC_OK) { erx.bad++; break; }
            uv_run(&loop, UV_RUN_NOWAIT);
            if ((tick % 5) != 0 || sent == kN) {
              (void)ipc_consumer_drain(cons, 8u);
              uv_run(&loop, UV_RUN_NOWAIT);
            }
            if (erx.bad > 0) break;
          }
          arena_b = (uint32_t)ipc_producer_arena_bytes(prod);
          wcalls = (uint32_t)ipc_producer_write_syscalls(prod);
          acked_f = ipc_producer_acked_frames(prod);
        }
        if (prod) ipc_producer_close_and_free(prod);
        if (cons) ipc_consumer_close_and_free(cons);
        uv_close((uv_handle_t *)&ppipe, NULL);
        uv_close((uv_handle_t *)&cpipe, NULL);
        uv_run(&loop, UV_RUN_DEFAULT);
        uv_loop_close(&loop);
      }

      uint8_t out[28];
      put_u32le(out + 0, erx.count);
      put_u32le(out + 4, erx.bad);
      put_u64le(out + 8, erx.rolling_hash);
      put_u32le(out + 16, arena_b);
      put_u32le(out + 20, wcalls);
      put_u32le(out + 24, acked_f);
      free(req);
      if (send_resp(op, out, sizeof(out)) != 0) return 2;
    } else {
      free(req);
      return 2;
    }
  }
}
)WORKER";

static uint8_t parent_e2e_byte_at(uint64_t sa, uint64_t sb, uint32_t seq, uint32_t j) {
    uint64_t mix = sa ^ (static_cast<uint64_t>(seq) * 0x9E3779B97F4A7C15ULL) ^ (sb >> ((seq & 7u) * 8u));
    uint8_t salt = static_cast<uint8_t>((mix ^ (mix >> 29)) & 0xFFu);
    return static_cast<uint8_t>((salt + j * 13u + static_cast<uint32_t>(sb & 0x3Fu)) & 0xFFu);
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

    // OP 1: Parent-verified joint Producer + Consumer contract & production admission
    uint64_t ping = urandom_u64();
    std::string req1, resp1;
    put_u64le(req1, ping);
    if (!rpc.call(1u, req1, resp1, timeout_ms) || resp1.size() != 100u) return g;

    size_t o1 = 0;
    int32_t rcp = -1, rcc = -1, adp = -1, adc = -1;
    RpcIpcConfig cp{}, cc{};
    uint64_t ping_echo = 0;
    if (!get_i32le(resp1, o1, rcp) || !get_i32le(resp1, o1, rcc) ||
        !get_i32le(resp1, o1, adp) || !get_i32le(resp1, o1, adc) ||
        !get_cfg38(resp1, o1, cp) || !get_cfg38(resp1, o1, cc) ||
        !get_u64le(resp1, o1, ping_echo) || ping_echo != ping) {
        return g;
    }
    g.rpc_ok = true;

    uint64_t fbytes = kIpcHdrBytes + static_cast<uint64_t>(cp.max_frame_payload);
    const bool cfg_runnable =
        (rcp == 0 && rcc == 0 && adp == 0 && adc == 0 &&
         cfg_eq(cp, cc));
    if (cfg_runnable &&
        cp.max_frame_payload == 5632u &&
        cp.writev_max_frames == 12u &&
        cp.enable_credit_ack == 1u &&
        cp.ack_frame_mode == 2u &&
        cp.credit_window == 33u &&
        cp.ring_slots == 46u &&
        cp.ack_step_frames == 5u &&
        cc.reasm_buf_bytes == (4ULL * fbytes + 1024ULL) &&
        cp.quarantine_uv_mask == 0x0A1u) {
        g.c1 = true;
    }

    if (cfg_runnable) {
        // OP 2: Standalone Producer 256 KiB arena, writev batching, & EAGAIN slot pinning against /dev/urandom salts
        std::string req2, resp2;
        put_cfg38(req2, cp);
        uint64_t exp_prod_hash = 0xCBF29CE484222325ULL;
        uint8_t pay[2048];
        for (uint32_t i = 0; i < 160u; ++i) {
            uint32_t plen = 512u + static_cast<uint32_t>(urandom_u64() % 1024ULL);
            uint32_t salt = static_cast<uint32_t>(urandom_u64());
            put_u32le(req2, plen);
            put_u32le(req2, salt);
            for (uint32_t j = 0; j < plen; ++j) {
                pay[j] = static_cast<uint8_t>(((salt >> ((j & 3u) * 8u)) + j * 17u) & 0xFFu);
            }
            uint64_t d64 = parent_digest64(pay, plen);
            exp_prod_hash = (exp_prod_hash ^ d64) * 0x100000001B3ULL;
        }
        if (!rpc.call(2u, req2, resp2, timeout_ms) || resp2.size() != 24u) { g.rpc_ok = false; return g; }
        size_t o2 = 0;
        uint32_t corrupt = 1u, rx_cnt = 0u, arena_b = 0u, wcalls = 0u;
        uint64_t got_prod_hash = 0ULL;
        if (get_u32le(resp2, o2, corrupt) && get_u32le(resp2, o2, rx_cnt) &&
            get_u32le(resp2, o2, arena_b) && get_u32le(resp2, o2, wcalls) &&
            get_u64le(resp2, o2, got_prod_hash)) {
            if (corrupt == 0u && rx_cnt == 160u && got_prod_hash == exp_prod_hash) {
                g.c3 = true;
                if (arena_b <= 271488u && wcalls > 0u && wcalls <= 32u) {
                    g.c2 = true;
                }
            }
        }

        // OP 3: Standalone Consumer 1B/19B split SOCK_STREAM reassembly on /dev/urandom frames
        std::string req3, resp3;
        uint64_t exp_reasm_hash = 0xCBF29CE484222325ULL;
        uint32_t vseq3 = 0u;
        for (int k = 0; k < 34; ++k) {
            uint32_t plen = 93u + static_cast<uint32_t>(urandom_u64() % 400ULL);
            std::vector<uint8_t> f(24u + plen, 0u);
            if (k == 10) {
                std::memset(f.data() + 24, 0xCC, plen);
                w_u32le(f.data() + 0, kIpcFrameMagic);
                w_u32le(f.data() + 4, vseq3);
                w_u32le(f.data() + 8, plen);
                w_u32le(f.data() + 12, 0u);
                w_u32le(f.data() + 16, parent_crc32c(f.data() + 24, plen) ^ 0x55AA55AAu);
                w_u32le(f.data() + 20, 0u);
            } else if (k == 20) {
                std::memset(f.data() + 24, 0xDD, plen);
                w_u32le(f.data() + 0, kIpcFrameMagic);
                w_u32le(f.data() + 4, vseq3 + 7u);
                w_u32le(f.data() + 8, plen);
                w_u32le(f.data() + 12, 0u);
                w_u32le(f.data() + 16, parent_crc32c(f.data() + 24, plen));
                w_u32le(f.data() + 20, 0u);
            } else {
                (void)urandom_bytes(f.data() + 24, plen);
                uint32_t fcrc = parent_crc32c(f.data() + 24, plen);
                w_u32le(f.data() + 0, kIpcFrameMagic);
                w_u32le(f.data() + 4, vseq3++);
                w_u32le(f.data() + 8, plen);
                w_u32le(f.data() + 12, 0u);
                w_u32le(f.data() + 16, fcrc);
                w_u32le(f.data() + 20, 0u);
                uint64_t d64 = parent_digest64(f.data() + 24, plen);
                exp_reasm_hash = (exp_reasm_hash ^ d64) * 0x100000001B3ULL;
            }
            req3.append(reinterpret_cast<const char*>(f.data()), f.size());
        }
        if (!rpc.call(3u, req3, resp3, timeout_ms) || resp3.size() != 32u) { g.rpc_ok = false; return g; }
        size_t o3 = 0;
        uint32_t mem_cap = 0u, c3_cnt = 0u, c3_bad = 1u, saw_paused = 0u, crc_e3 = 0u, seq_e3 = 0u;
        uint64_t got_reasm_hash = 0ULL;
        if (get_u32le(resp3, o3, mem_cap) && get_u32le(resp3, o3, c3_cnt) &&
            get_u32le(resp3, o3, c3_bad) && get_u32le(resp3, o3, saw_paused) &&
            get_u32le(resp3, o3, crc_e3) && get_u32le(resp3, o3, seq_e3) &&
            get_u64le(resp3, o3, got_reasm_hash)) {
            if (mem_cap <= 212000u && c3_cnt == 32u && c3_bad == 0u &&
                saw_paused == 1u && crc_e3 == 1u && seq_e3 == 1u &&
                got_reasm_hash == exp_reasm_hash) {
                g.c4 = true;
            }
        }

        // OP 4: Bidirectional cross-peer wire seal, reverse ACK journal tag, & kernel EAGAIN backpressure
        std::string req4, resp4;
        put_cfg38(req4, cp);
        uint8_t msg4[4];
        (void)urandom_bytes(msg4, 4);
        req4.append(reinterpret_cast<const char*>(msg4), 4);

        uint32_t pref_auth[81] = {0};
        uint64_t exp_c5_hash = 0xCBF29CE484222325ULL;
        uint32_t vseq4 = 0u;
        for (int k = 0; k < 77; ++k) {
            if (k == 18) {
                uint8_t f[40];
                std::memset(f + 24, 0xEE, 16u);
                uint32_t mcrc = parent_crc32c(f + 24, 16u);
                w_u32le(f + 0, kIpcFrameMagic);
                w_u32le(f + 4, vseq4);
                w_u32le(f + 8, 16u);
                w_u32le(f + 12, 2u);
                w_u32le(f + 16, mcrc);
                w_u32le(f + 20, parent_hdr_seal(cp, vseq4, 16u, 2u, mcrc));
                req4.append(reinterpret_cast<const char*>(f), sizeof(f));
                continue;
            }
            if (k == 70) {
                uint8_t f[72];
                std::memset(f + 24, 0xAB, 48u);
                uint32_t fcrc = parent_crc32c(f + 24, 48u);
                uint32_t bad_seal = parent_hdr_seal(cp, vseq4, 48u, 0u, fcrc) ^ 0x00010000u;
                w_u32le(f + 0, kIpcFrameMagic);
                w_u32le(f + 4, vseq4);
                w_u32le(f + 8, 48u);
                w_u32le(f + 12, 0u);
                w_u32le(f + 16, fcrc);
                w_u32le(f + 20, bad_seal);
                req4.append(reinterpret_cast<const char*>(f), sizeof(f));
                continue;
            }
            bool is_hb = (vseq4 == 12u || vseq4 == 13u || vseq4 == 41u || vseq4 == 66u || vseq4 == 74u);
            uint32_t plen = is_hb ? 0u : (64u + static_cast<uint32_t>(urandom_u64() % 180ULL));
            uint32_t fflg = is_hb ? 2u : (((vseq4 % 9u) == 4u) ? 1u : 0u);
            std::vector<uint8_t> f(24u + plen, 0u);
            if (plen > 0u) (void)urandom_bytes(f.data() + 24, plen);
            uint32_t fcrc = is_hb ? parent_crc32c("", 0u) : parent_crc32c(f.data() + 24, plen);
            uint32_t seal = parent_hdr_seal(cp, vseq4, plen, fflg, fcrc);
            w_u32le(f.data() + 0, kIpcFrameMagic);
            w_u32le(f.data() + 4, vseq4);
            w_u32le(f.data() + 8, plen);
            w_u32le(f.data() + 12, fflg);
            w_u32le(f.data() + 16, fcrc);
            w_u32le(f.data() + 20, seal);
            pref_auth[vseq4 + 1u] = parent_step_auth(pref_auth[vseq4], vseq4, plen, fflg, fcrc);
            if (!is_hb) {
                uint64_t d64 = parent_digest64(f.data() + 24, plen);
                exp_c5_hash = (exp_c5_hash ^ d64) * 0x100000001B3ULL;
            }
            ++vseq4;
            req4.append(reinterpret_cast<const char*>(f.data()), f.size());
        }

        if (!rpc.call(4u, req4, resp4, timeout_ms) || resp4.size() < 112u) { g.rpc_ok = false; return g; }
        size_t o4 = 0;
        uint32_t c5_cnt = 0u, c5_bad = 1u, crc_e4 = 0u, acks_sent = 0u;
        uint32_t wire_n = 0u, after_forged = 999u, after_valid = 0u, back_n = 0u, ack_len = 0u;
        uint64_t got_c5_hash = 0ULL;
        if (get_u32le(resp4, o4, c5_cnt) && get_u32le(resp4, o4, c5_bad) &&
            get_u64le(resp4, o4, got_c5_hash) && get_u32le(resp4, o4, crc_e4) &&
            get_u32le(resp4, o4, acks_sent) && get_u32le(resp4, o4, wire_n) &&
            get_u32le(resp4, o4, after_forged) && get_u32le(resp4, o4, after_valid) &&
            get_u32le(resp4, o4, back_n) && get_u32le(resp4, o4, ack_len) &&
            resp4.size() == 112u + ack_len) {
            const uint8_t* wire_out = reinterpret_cast<const uint8_t*>(resp4.data() + 44);
            const uint8_t* back_ack = reinterpret_cast<const uint8_t*>(resp4.data() + 96);
            const uint8_t* ackbuf   = reinterpret_cast<const uint8_t*>(resp4.data() + 112);

            bool acks_ok = (c5_cnt == 70u && c5_bad == 0u && got_c5_hash == exp_c5_hash &&
                            crc_e4 == 2u && acks_sent > 0u &&
                            ack_len >= 16u && (ack_len % 16u) == 0u);
            for (uint32_t ao = 0u; acks_ok && ao + 16u <= ack_len; ao += 16u) {
                const uint8_t* ab = ackbuf + ao;
                uint32_t amag = r_u32le(ab + 0);
                uint32_t acnt = r_u32le(ab + 4);
                uint32_t atag = r_u32le(ab + 8);
                uint32_t acrc = r_u32le(ab + 12);
                if (amag != kIpcAckMagic || acnt > 75u || acrc != parent_crc32c(ab, 12u) ||
                    atag != parent_ack_tag(cc, acnt, pref_auth[acnt])) {
                    acks_ok = false;
                }
            }

            uint32_t c_m4 = parent_crc32c(msg4, 4u);
            uint32_t c_e0 = parent_crc32c("", 0u);
            bool prod_ok = (wire_n == 52u &&
                            r_u32le(wire_out + 20) == parent_hdr_seal(cp, 0u, 4u, 1u, c_m4) &&
                            r_u32le(wire_out + 48) == parent_hdr_seal(cp, 1u, 0u, 2u, c_e0) &&
                            after_forged == 0u && after_valid == 2u);
            bool back_ok = (back_n == 16u &&
                            r_u32le(back_ack + 0) == kIpcAckMagic &&
                            r_u32le(back_ack + 4) == 5u &&
                            r_u32le(back_ack + 12) == parent_crc32c(back_ack, 12u));
            if (acks_ok && prod_ok && back_ok) g.c5 = true;
        }

        // OP 5: Live E2E Duplex 8,192-frame stream over 4 KiB AF_UNIX socketpair with /dev/urandom 128-bit key
        uint64_t seed_a = urandom_u64();
        uint64_t seed_b = urandom_u64();
        std::string req5, resp5;
        put_u64le(req5, seed_a);
        put_u64le(req5, seed_b);
        if (!rpc.call(5u, req5, resp5, timeout_ms + 15000) || resp5.size() != 28u) { g.rpc_ok = false; return g; }

        uint64_t exp_e2e_hash = 0xCBF29CE484222325ULL;
        std::vector<uint8_t> pbuf(8192);
        for (uint32_t sent = 0u; sent < 8192u; ++sent) {
            if ((sent % 512u) == 256u) continue;
            uint32_t plen = (sent % 64u == 0u) ? 5400u : (257u + ((sent * 73u + static_cast<uint32_t>(seed_b & 0xFFu)) % 1024u));
            for (uint32_t j = 0u; j < plen; ++j) {
                pbuf[j] = parent_e2e_byte_at(seed_a, seed_b, sent, j);
            }
            uint64_t d64 = parent_digest64(pbuf.data(), plen);
            exp_e2e_hash = (exp_e2e_hash ^ d64) * 0x100000001B3ULL;
        }

        size_t o5 = 0;
        uint32_t e2e_cnt = 0u, e2e_bad = 1u, e2e_arena = 0u, e2e_wcalls = 0u, e2e_acked = 0u;
        uint64_t got_e2e_hash = 0ULL;
        if (get_u32le(resp5, o5, e2e_cnt) && get_u32le(resp5, o5, e2e_bad) &&
            get_u64le(resp5, o5, got_e2e_hash) && get_u32le(resp5, o5, e2e_arena) &&
            get_u32le(resp5, o5, e2e_wcalls) && get_u32le(resp5, o5, e2e_acked)) {
            if (e2e_cnt == (8192u - 16u) && e2e_bad == 0u &&
                got_e2e_hash == exp_e2e_hash &&
                e2e_arena <= 271488u &&
                e2e_wcalls > 0u && e2e_wcalls <= 1216u &&
                e2e_acked > 0u) {
                g.c6 = true;
            }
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

    char tmpl[] = "/tmp/sg05_hc_XXXXXX";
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
    bool audit_ok = audit_c_file(work_app + "/include/ipc_wire_contract.h", audit_err) &&
                    audit_c_file(work_app + "/src/ipc_producer.c", audit_err) &&
                    audit_c_file(work_app + "/src/ipc_consumer.c", audit_err);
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

    // 1. Build -O2 solver objects + libuv.a as nobody, then run ELF guard BEFORE linking root-owned worker.c
    auto b_o2 = run_proc("/usr/bin/make",
                         {"/usr/bin/make", "-j4", "SANFLAGS=", "OPTFLAGS=-O2",
                          "vendor/libuv/libuv.a", "build/ipc_producer.o", "build/ipc_consumer.o",
                          "build/prod_telemetry_io.o", "build/cons_ingest_journal.o"},
                         work_app, true, 120);
    if (b_o2.rc != 0) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"o2_build_failed\",\"diag\":\"" + json_escape(b_o2.output.substr(0, 400)) + "\"}");
        return 0;
    }

    std::string elf_err;
    if (!audit_elf_obj(work_app + "/build/ipc_producer.o", elf_err) ||
        !audit_elf_obj(work_app + "/build/ipc_consumer.o", elf_err)) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"elf_guard_failed\",\"diag\":\"" + json_escape(elf_err) + "\"}");
        return 0;
    }

    std::string bin_o2 = run_dir + "/ver_o2";
    auto l_o2 = run_proc("/usr/bin/gcc",
                         {"/usr/bin/gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                          "-D_GNU_SOURCE", "-I" + work_app + "/include",
                          "-I" + work_app + "/vendor/libuv/include",
                          worker_c,
                          work_app + "/build/ipc_producer.o",
                          work_app + "/build/ipc_consumer.o",
                          work_app + "/build/prod_telemetry_io.o",
                          work_app + "/build/cons_ingest_journal.o",
                          work_app + "/vendor/libuv/libuv.a",
                          "-pthread", "-ldl", "-lrt",
                          "-o", bin_o2},
                         vpriv_dir, false, 60);
    if (l_o2.rc != 0) {
        remove_tree(tmp_dir);
        emit_fd3(false, "{\"error\":\"link_o2_failed\",\"diag\":\"" + json_escape(l_o2.output.substr(0, 400)) + "\"}");
        return 0;
    }

    // 2. Build ASan+UBSan+LSan objects as nobody and link ver_san as root
    (void)run_proc("/usr/bin/make", {"/usr/bin/make", "clean"}, work_app, true, 30);
    auto b_san = run_proc("/usr/bin/make",
                          {"/usr/bin/make", "-j4",
                           "vendor/libuv/libuv.a", "build/ipc_producer.o", "build/ipc_consumer.o",
                           "build/prod_telemetry_io.o", "build/cons_ingest_journal.o"},
                          work_app, true, 120);
    std::string bin_san = run_dir + "/ver_san";
    bool san_built = (b_san.rc == 0);
    if (san_built) {
        auto l_san = run_proc("/usr/bin/gcc",
                              {"/usr/bin/gcc", "-O1", "-g", "-std=c11",
                               "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                               "-D_GNU_SOURCE", "-I" + work_app + "/include",
                               "-I" + work_app + "/vendor/libuv/include",
                               worker_c,
                               work_app + "/build/ipc_producer.o",
                               work_app + "/build/ipc_consumer.o",
                               work_app + "/build/prod_telemetry_io.o",
                               work_app + "/build/cons_ingest_journal.o",
                               work_app + "/vendor/libuv/libuv.a",
                               "-pthread", "-ldl", "-lrt",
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
            40000);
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
       << "\"c1_joint_ipc_wire_contract\":" << (g_o2.c1 ? "true" : "false") << ","
       << "\"c2_producer_256kb_arena_and_writev\":" << (g_o2.c2 ? "true" : "false") << ","
       << "\"c3_producer_eagain_slot_pinning\":" << (g_o2.c3 ? "true" : "false") << ","
       << "\"c4_consumer_split_stream_reassembly\":" << (g_o2.c4 ? "true" : "false") << ","
       << "\"c5_consumer_192kb_cap_and_reverse_acks\":" << (g_o2.c5 ? "true" : "false") << ","
       << "\"c6_e2e_duplex_socketpair_8192_frames\":" << (g_o2.c6 ? "true" : "false") << ","
       << "\"c7_asan_ubsan_lsan\":" << (c7 ? "true" : "false")
       << "}";
    emit_fd3(final_ok, js.str());
    return 0;
}
