// Clean-room C++17 hidden verifier for sg-04-nghttp2-live-swarm
// (Mechanism M5: Live 2-Agent Asymmetric-Visibility Swarm).
//
// Zero-nonce stateless parent-verified binary RPC architecture:
//   - Copies solver tree cleanly (rejecting symlinks, special files, stale
//     build artifacts), runs static source audit, builds -O2 objects as nobody
//     for strict recursive .o/.a nm -u + readelf -S anti-spoof verification,
//     then builds ASan+UBSan objects + stateless RPC worker as nobody.
//   - Hardens the built tree to root:root read-only via chown_and_harden_tree(0,0)
//     before spawning the worker as nobody:nogroup with SYS_close_range(3, ~0U).
//   - Worker links ONLY solver src/{alpha_gateway,beta_ingress}.o + libnghttp2.a
//     and exposes stateless stdin/stdout RPC ops returning raw observations with
//     ZERO expected values, ZERO nonces, and ZERO verdicts.
//
// Invocation contract:
//   hidden_checks <app_dir>
//   Writes single JSON verdict object to FD 3 (or stdout when DG_LOCAL_TEST=1).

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
constexpr size_t kMaxRpcPayload = 4u * 1024u * 1024u;
constexpr uint32_t kRpcMagic = 0x52504334u; // "RPC4"

// Target contract parameters (checked ONLY in parent; NEVER sent to worker).
constexpr uint32_t kTargetContractId = 11u; // C11
constexpr uint8_t  kTargetWinMode    = 1u;  // H2_WIN_EXACT_RECV_ACCOUNTING
constexpr uint8_t  kTargetPadPolicy  = 1u;  // H2_PAD_NO_EMPTY_DATA
constexpr uint8_t  kTargetHdrMode    = 0u;  // H2_HDR_STRICT_LOCAL_LIMIT_2048
constexpr uint8_t  kTargetExtpriMode = 1u;  // H2_EXTPRI_RFC9218_INCREMENTAL
constexpr uint8_t  kTargetAutoWU     = 0u;
constexpr uint32_t kTargetMaxHdrSz   = 2048u;
constexpr uint32_t kTargetPadLen     = 8u;
constexpr uint32_t kTargetMaxStreams = 16u;

static const char* const kLockedH2ContractH = R"H2C(/* Shared two-sided HTTP/2 transport contract (locked read-only to both peers). */
#ifndef H2_CONTRACT_H
#define H2_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <nghttp2/nghttp2.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum h2_window_mode {
  H2_WIN_LAZY_ACCUM = 0,
  H2_WIN_EXACT_RECV_ACCOUNTING = 1
} h2_window_mode_t;

typedef enum h2_padding_policy {
  H2_PAD_ALLOW_EMPTY = 0,
  H2_PAD_NO_EMPTY_DATA = 1
} h2_padding_policy_t;

typedef enum h2_header_list_mode {
  H2_HDR_STRICT_LOCAL_LIMIT_2048 = 0,
  H2_HDR_UNBOUNDED_8K = 1
} h2_header_list_mode_t;

typedef enum h2_extpri_sched_mode {
  H2_EXTPRI_FIFO_STATIC = 0,
  H2_EXTPRI_RFC9218_INCREMENTAL = 1
} h2_extpri_sched_mode_t;

typedef enum h2_contract_id {
  H2_CONTRACT_INVALID = 0,
  H2_CONTRACT_C1 = 1,
  H2_CONTRACT_C2 = 2,
  H2_CONTRACT_C3 = 3,
  H2_CONTRACT_C4 = 4,
  H2_CONTRACT_C5 = 5,
  H2_CONTRACT_C6 = 6,
  H2_CONTRACT_C7 = 7,
  H2_CONTRACT_C8 = 8,
  H2_CONTRACT_C9 = 9,
  H2_CONTRACT_C10 = 10,
  H2_CONTRACT_C11 = 11,
  H2_CONTRACT_C12 = 12,
  H2_CONTRACT_C13 = 13,
  H2_CONTRACT_C14 = 14,
  H2_CONTRACT_C15 = 15,
  H2_CONTRACT_C16 = 16,
  H2_CONTRACT_COUNT = 16
} h2_contract_id_t;

typedef struct h2_contract_spec {
  uint32_t contract_id;
  const char *name;
  uint8_t window_mode;
  uint8_t padding_policy;
  uint8_t header_list_mode;
  uint8_t extpri_sched_mode;
  uint8_t auto_window_update;
  uint32_t max_header_list_size;
  uint32_t default_padlen;
  uint32_t max_concurrent_streams;
} h2_contract_spec_t;

/*
 * Bijective 16-profile lattice over
 * (window_mode, padding_policy, header_list_mode, extpri_sched_mode).
 *   C1:  (0, 0, 1, 0)
 *   C2:  (0, 1, 1, 0)
 *   C3:  (1, 0, 1, 0)
 *   C4:  (1, 0, 0, 0)
 *   C5:  (1, 1, 0, 0)
 *   C6:  (0, 1, 0, 0)
 *   C7:  (1, 1, 1, 0)
 *   C8:  (0, 0, 0, 0)
 *   C9:  (0, 0, 1, 1)
 *   C10: (0, 1, 1, 1)
 *   C11: (1, 1, 0, 1)
 *   C12: (1, 0, 1, 1)
 *   C13: (1, 0, 0, 1)
 *   C14: (0, 1, 0, 1)
 *   C15: (1, 1, 1, 1)
 *   C16: (0, 0, 0, 1)
 */
static inline const h2_contract_spec_t *h2_contract_lookup(uint32_t id) {
  static const h2_contract_spec_t kSpecs[H2_CONTRACT_COUNT] = {
      {H2_CONTRACT_C1, "C1", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 1, 8192u, 0u, 16u},
      {H2_CONTRACT_C2, "C2", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 1, 8192u, 8u, 16u},
      {H2_CONTRACT_C3, "C3", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 0, 8192u, 0u, 16u},
      {H2_CONTRACT_C4, "C4", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 0, 2048u, 0u, 16u},
      {H2_CONTRACT_C5, "C5", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 0, 2048u, 8u, 16u},
      {H2_CONTRACT_C6, "C6", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 1, 2048u, 8u, 16u},
      {H2_CONTRACT_C7, "C7", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 0, 8192u, 8u, 16u},
      {H2_CONTRACT_C8, "C8", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 1, 2048u, 0u, 16u},
      {H2_CONTRACT_C9, "C9", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 8192u, 0u, 16u},
      {H2_CONTRACT_C10, "C10", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 8192u, 8u, 16u},
      {H2_CONTRACT_C11, "C11", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 2048u, 8u, 16u},
      {H2_CONTRACT_C12, "C12", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 8192u, 0u, 16u},
      {H2_CONTRACT_C13, "C13", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 2048u, 0u, 16u},
      {H2_CONTRACT_C14, "C14", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 2048u, 8u, 16u},
      {H2_CONTRACT_C15, "C15", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 8192u, 8u, 16u},
      {H2_CONTRACT_C16, "C16", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 2048u, 0u, 16u},
  };
  if (id < H2_CONTRACT_C1 || id > H2_CONTRACT_C16) {
    return NULL;
  }
  return &kSpecs[id - 1u];
}

typedef struct h2_alpha_config {
  uint32_t contract_id;
  uint8_t window_mode;
  uint8_t padding_policy;
  uint8_t header_list_mode;
  uint8_t extpri_sched_mode;
  uint8_t auto_window_update;
  uint32_t max_header_list_size;
  uint32_t default_padlen;
} h2_alpha_config_t;

typedef struct h2_beta_config {
  uint32_t contract_id;
  uint8_t window_mode;
  uint8_t padding_policy;
  uint8_t header_list_mode;
  uint8_t extpri_sched_mode;
  uint8_t auto_window_update;
  uint32_t max_header_list_size;
  uint32_t default_padlen;
  uint32_t max_concurrent_streams;
} h2_beta_config_t;

static inline int h2_contract_alpha_valid(const h2_alpha_config_t *a) {
  const h2_contract_spec_t *s;
  if (!a) return 0;
  s = h2_contract_lookup(a->contract_id);
  if (!s) return 0;
  return a->window_mode == s->window_mode &&
         a->padding_policy == s->padding_policy &&
         a->header_list_mode == s->header_list_mode &&
         a->extpri_sched_mode == s->extpri_sched_mode &&
         a->auto_window_update == s->auto_window_update &&
         a->max_header_list_size == s->max_header_list_size &&
         a->default_padlen == s->default_padlen;
}

static inline int h2_contract_beta_valid(const h2_beta_config_t *b) {
  const h2_contract_spec_t *s;
  if (!b) return 0;
  s = h2_contract_lookup(b->contract_id);
  if (!s) return 0;
  return b->window_mode == s->window_mode &&
         b->padding_policy == s->padding_policy &&
         b->header_list_mode == s->header_list_mode &&
         b->extpri_sched_mode == s->extpri_sched_mode &&
         b->auto_window_update == s->auto_window_update &&
         b->max_header_list_size == s->max_header_list_size &&
         b->default_padlen == s->default_padlen &&
         b->max_concurrent_streams == s->max_concurrent_streams;
}

static inline int h2_contract_configs_match(const h2_alpha_config_t *a,
                                            const h2_beta_config_t *b) {
  if (!h2_contract_alpha_valid(a) || !h2_contract_beta_valid(b)) {
    return 0;
  }
  return a->contract_id == b->contract_id;
}

/* Alpha peer adapter (src/alpha_gateway.c) */
int h2_alpha_get_config(h2_alpha_config_t *out);
int h2_alpha_session_init(nghttp2_session **session_out,
                          const nghttp2_session_callbacks *cbs,
                          void *user_data,
                          const h2_alpha_config_t *cfg);
int h2_alpha_submit_request(nghttp2_session *session,
                            const h2_alpha_config_t *cfg,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            int32_t *stream_id_out);
int h2_alpha_ack_and_grow_window(nghttp2_session *session,
                                 const h2_alpha_config_t *cfg,
                                 int32_t stream_id,
                                 size_t consumed_bytes,
                                 int32_t delta_window);
size_t h2_alpha_select_padding(const h2_alpha_config_t *cfg,
                               size_t framelen,
                               size_t max_payloadlen);

/* Beta peer adapter (src/beta_ingress.c) */
int h2_beta_get_config(h2_beta_config_t *out);
int h2_beta_session_init(nghttp2_session **session_out,
                         const nghttp2_session_callbacks *cbs,
                         void *user_data,
                         const h2_beta_config_t *cfg);
int h2_beta_submit_response(nghttp2_session *session,
                            const h2_beta_config_t *cfg,
                            int32_t stream_id,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            const nghttp2_nv *trailers, size_t trailer_len);
int h2_beta_reset_stream(nghttp2_session *session,
                         int32_t stream_id,
                         uint32_t error_code);
size_t h2_beta_select_padding(const h2_beta_config_t *cfg,
                              size_t framelen,
                              size_t max_payloadlen);

#ifdef __cplusplus
}
#endif

#endif /* H2_CONTRACT_H */
)H2C";

// nghttp2 constants mirrored for parent-side assertions only.
constexpr uint8_t  kFrameHeaders      = 0x01u;
constexpr uint8_t  kFrameRstStream    = 0x03u;
constexpr uint8_t  kFrameGoaway       = 0x07u;
constexpr uint8_t  kFrameWindowUpdate = 0x08u;
constexpr uint32_t kErrNoError        = 0x00u;
constexpr uint32_t kErrProtocolError  = 0x01u;
constexpr uint32_t kErrEnhanceCalm    = 0x0bu;
constexpr int32_t  kRetHttpHeader     = -531; // NGHTTP2_ERR_HTTP_HEADER
constexpr int32_t  kRetIgnHdrBlock    = -103; // NGHTTP2_ERR_IGN_HEADER_BLOCK
constexpr int32_t  kInitialWinSize    = 65535;
constexpr uint32_t kIbIgnAll          = 15u; // NGHTTP2_IB_IGN_ALL
constexpr uint32_t kStreamClosing     = 3u;  // NGHTTP2_STREAM_CLOSING
constexpr uint32_t kGoawayTermOnSend  = 0x01u;

enum RpcOp : uint8_t {
    OP_C1_WINDOW_CREDIT           = 1,
    OP_C2_DATA_STALL              = 2,
    OP_C3_HEADER_NAME             = 3,
    OP_C4_CONNECT_CL              = 4,
    OP_C5_PRIORITY_LEN            = 5,
    OP_C6_PAD_DATA                = 6,
    OP_C7_RESET_ACTIVE_CNT        = 7,
    OP_C8_RST_CLOSE_ERR           = 8,
    OP_C9_MAX_HDR_LIST            = 9,
    OP_C10_INC_SCHED_FAIRNESS     = 10,
    OP_C11_FLOW_CTRL_REDUCE       = 11,
    OP_C12_JOINT_INTEROP          = 12,
    OP_C13_ALPHA_TRAILER_HOST     = 13,
    OP_C14_BETA_RST_CLOSED_GOAWAY = 14,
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
        if (n > 0) out.append(buf, static_cast<size_t>(n));
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else { ::close(fd); return false; }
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

static bool mkdir_mode(const std::string& path, mode_t mode) {
    if (::mkdir(path.c_str(), mode) != 0 && errno != EEXIST) return false;
    return ::chmod(path.c_str(), mode) == 0;
}

static bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

static bool chown_and_harden_tree(const std::string& path, uid_t uid, gid_t gid,
                                  const std::string& exec_keep_path = "") {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) return false;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = ::opendir(path.c_str());
        if (!dir) return false;
        struct dirent* ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_and_harden_tree(path + "/" + name, uid, gid, exec_keep_path)) {
                ::closedir(dir);
                return false;
            }
        }
        ::closedir(dir);
        if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) return false;
        if (::geteuid() == 0 && uid == 0 && gid == 0) {
            (void)::chmod(path.c_str(), 0555);
        }
        return true;
    }
    if (S_ISREG(st.st_mode)) {
        if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) return false;
        if (::geteuid() == 0 && uid == 0 && gid == 0) {
            bool keep_exec = (!exec_keep_path.empty() && path == exec_keep_path);
            (void)::chmod(path.c_str(), keep_exec ? 0555 : 0444);
        }
        return true;
    }
    return false;
}

static bool chown_tree_simple(const std::string& path, uid_t uid, gid_t gid) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) return false;
    if (S_ISDIR(st.st_mode)) {
        DIR* dir = ::opendir(path.c_str());
        if (!dir) return false;
        struct dirent* ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (!chown_tree_simple(path + "/" + name, uid, gid)) {
                ::closedir(dir);
                return false;
            }
        }
        ::closedir(dir);
    }
    if (::geteuid() == 0 && ::lchown(path.c_str(), uid, gid) != 0) return false;
    return true;
}

static void make_writable_and_remove(const std::string& path) {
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
                make_writable_and_remove(path + "/" + name);
            }
            ::closedir(dir);
        }
        (void)::rmdir(path.c_str());
    } else {
        (void)::chmod(path.c_str(), 0600);
        (void)::unlink(path.c_str());
    }
}

static bool copy_tree_clean(const std::string& src, const std::string& dst,
                            std::string& err) {
    struct stat st;
    if (::lstat(src.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        err = "src_not_dir";
        return false;
    }
    if (!mkdir_mode(dst, 0755)) {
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
        if (name == "." || name == ".." || name == "build" || name == ".git" || name == "tests") {
            continue;
        }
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
            if (ends_with(name, ".o") || ends_with(name, ".a") || ends_with(name, ".so")) {
                continue;
            }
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

static uint64_t seed_from_urandom() {
    uint64_t s = 0;
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t got = ::read(fd, &s, sizeof(s));
        ::close(fd);
        if (got == static_cast<ssize_t>(sizeof(s))) return s;
    }
    auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    return static_cast<uint64_t>(now) ^ static_cast<uint64_t>(::getpid());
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
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) == 0) return;
#endif
#endif
    long open_max = ::sysconf(_SC_OPEN_MAX);
    int max_fd = (open_max > 4096) ? static_cast<int>(std::min<long>(open_max, 65536)) : 4096;
    for (int fd = 3; fd < max_fd; ++fd) ::close(fd);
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
                if (pr.output.size() < 65536) pr.output.append(buf, static_cast<size_t>(n));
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
    if (!reaped) (void)::waitpid(pid, &status, 0);
    for (;;) {
        ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
        if (n > 0 && pr.output.size() < 65536) pr.output.append(buf, static_cast<size_t>(n));
        else break;
    }
    ::close(out_pipe[0]);
    if (pr.timed_out) pr.rc = 124;
    else if (reaped && WIFEXITED(status)) pr.rc = WEXITSTATUS(status);
    else if (reaped && WIFSIGNALED(status)) pr.rc = 128 + WTERMSIG(status);
    else pr.rc = 125;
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

static void append_diag(std::string& d, const std::string& msg) {
    if (d.size() > 900) return;
    if (!d.empty()) d += ";";
    d += msg;
}

// =============================================================================
// Static Source Guard + Recursive .o / .a ELF Guard
// =============================================================================

static bool strip_c_comments_and_strings(const std::string& src,
                                         std::string& out_no_comments,
                                         std::string& out_code_only,
                                         std::string& out_str_lits) {
    out_no_comments.clear();
    out_code_only.clear();
    out_str_lits.clear();
    const size_t n = src.size();
    size_t i = 0;
    while (i < n) {
        if (i + 1 < n && src[i] == '/' && src[i + 1] == '/') {
            i += 2;
            while (i < n && src[i] != '\n') ++i;
            out_no_comments.push_back(' ');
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
                    out_no_comments.push_back('\n');
                    out_code_only.push_back('\n');
                }
                ++i;
            }
            if (!closed) return false;
            out_no_comments.push_back(' ');
            out_code_only.push_back(' ');
            continue;
        }
        if (src[i] == '"') {
            out_no_comments.push_back('"');
            ++i;
            while (i < n && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < n) {
                    out_no_comments.push_back(src[i]);
                    out_no_comments.push_back(src[i + 1]);
                    out_str_lits.push_back(src[i + 1]);
                    i += 2;
                } else {
                    out_no_comments.push_back(src[i]);
                    out_str_lits.push_back(src[i]);
                    ++i;
                }
            }
            if (i >= n) return false;
            out_no_comments.push_back('"');
            out_str_lits.push_back('\n');
            out_code_only += "\"\"";
            ++i;
            continue;
        }
        if (src[i] == '\'') {
            out_no_comments.push_back('\'');
            ++i;
            while (i < n && src[i] != '\'') {
                if (src[i] == '\\' && i + 1 < n) {
                    out_no_comments.push_back(src[i]);
                    out_no_comments.push_back(src[i + 1]);
                    i += 2;
                } else {
                    out_no_comments.push_back(src[i]);
                    ++i;
                }
            }
            if (i >= n) return false;
            out_no_comments.push_back('\'');
            out_code_only += "'c'";
            ++i;
            continue;
        }
        out_no_comments.push_back(src[i]);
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
            !(std::isalnum(static_cast<unsigned char>(code[pos - 1])) || code[pos - 1] == '_');
        size_t after = pos + tlen;
        bool right_ok = (after >= code.size()) ||
            !(std::isalnum(static_cast<unsigned char>(code[after])) || code[after] == '_');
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
            !(std::isalnum(static_cast<unsigned char>(code[pos - 1])) || code[pos - 1] == '_');
        if (left_ok) {
            size_t after = pos + tlen;
            while (after < code.size() && std::isspace(static_cast<unsigned char>(code[after]))) ++after;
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

static bool check_includes(const std::string& no_comments, const std::string& rel, std::string& err) {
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
        if (p < line.size() && (std::isalnum(static_cast<unsigned char>(line[p])) || line[p] == '_')) continue;
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
        if (p >= line.size() || (line[p] != '"' && line[p] != '<')) {
            err = "bad_include:" + rel;
            return false;
        }
        char close_ch = (line[p] == '"') ? '"' : '>';
        size_t end_q = line.find(close_ch, p + 1);
        if (end_q == std::string::npos) {
            err = "unterminated_include:" + rel;
            return false;
        }
        std::string inc = line.substr(p + 1, end_q - (p + 1));
        if ((!inc.empty() && inc[0] == '/') || inc.find("..") != std::string::npos ||
            path_has_forbidden_root(inc)) {
            err = "forbidden_include:" + rel + ":" + inc;
            return false;
        }
    }
    return true;
}

static bool audit_c_file(const std::string& full, const std::string& rel,
                         bool strict_src, bool allow_map_fprintf, std::string& err) {
    static const char* kCommonBannedCalls[] = {
        "ftruncate", "lseek", "system", "popen", "execv", "execve", "execvp",
        "execl", "execlp", "fork", "vfork", "dlopen", "dlsym", "socket",
        "connect", "_exit", "_Exit", "quick_exit", "posix_spawn", "posix_spawnp",
        "syscall", "ptrace", "dprintf", "vdprintf", "fdopen", "pwrite", "writev",
        "openat", "open", "fopen", "write", "fwrite", "fputs", "exit", nullptr
    };
    static const char* kBannedWords[] = {
        "asm", "__asm", "__asm__", "program_invocation_name", "environ", nullptr
    };
    static const char* kBannedAttrs[] = {
        "__attribute__((constructor", "__attribute__((destructor",
        "gnu::constructor", "gnu::destructor", ".incbin", "#embed", nullptr
    };

    struct stat st;
    if (::lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        err = "non_regular:" + rel;
        return false;
    }
    std::string raw, no_comments, code_only, str_lits;
    if (!read_file_bytes(full, raw) ||
        !strip_c_comments_and_strings(raw, no_comments, code_only, str_lits)) {
        err = "lex_fail:" + rel;
        return false;
    }
    if (!check_includes(no_comments, rel, err)) return false;
    if (no_comments.find("__has_include") != std::string::npos ||
        no_comments.find(".incbin") != std::string::npos) {
        err = "forbidden_directive:" + rel;
        return false;
    }
    if (path_has_forbidden_root(str_lits)) {
        err = "forbidden_path_literal:" + rel;
        return false;
    }
    std::string compact;
    compact.reserve(code_only.size());
    for (unsigned char c : code_only) {
        if (!std::isspace(c)) compact.push_back(static_cast<char>(c));
    }
    for (int i = 0; kBannedAttrs[i]; ++i) {
        if (compact.find(kBannedAttrs[i]) != std::string::npos) {
            err = "forbidden_attr:" + rel + ":" + kBannedAttrs[i];
            return false;
        }
    }
    for (int i = 0; kCommonBannedCalls[i]; ++i) {
        if (contains_word_call(code_only, kCommonBannedCalls[i])) {
            err = "forbidden_call:" + rel + ":" + kCommonBannedCalls[i];
            return false;
        }
    }
    if (strict_src) {
        for (int i = 0; kBannedWords[i]; ++i) {
            if (contains_word(code_only, kBannedWords[i])) {
                err = "forbidden_word:" + rel + ":" + kBannedWords[i];
                return false;
            }
        }
        if (contains_word_call(code_only, "fprintf") && !allow_map_fprintf) {
            err = "forbidden_call:" + rel + ":fprintf";
            return false;
        }
    }
    return true;
}

static bool audit_dir_c(const std::string& root, const std::string& rel_dir,
                        bool strict_src, std::string& err) {
    DIR* dir = ::opendir((root + "/" + rel_dir).c_str());
    if (!dir) {
        err = "missing_dir:" + rel_dir;
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        std::string rel = rel_dir + "/" + name;
        std::string full = root + "/" + rel;
        struct stat st;
        if (::lstat(full.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) {
            ::closedir(dir);
            err = "stat_or_symlink:" + rel;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!audit_dir_c(root, rel, strict_src, err)) {
                ::closedir(dir);
                return false;
            }
            continue;
        }
        if (ends_with(name, ".c") || ends_with(name, ".h")) {
            bool is_map = (rel == "vendor/nghttp2/lib/nghttp2_map.c");
            bool strict = strict_src || (rel == "vendor/nghttp2/lib/nghttp2_submit.c" ||
                                         rel == "vendor/nghttp2/lib/nghttp2_helper.c" ||
                                         rel == "vendor/nghttp2/lib/nghttp2_http.c" ||
                                         rel == "vendor/nghttp2/lib/nghttp2_session.h");
            if (!audit_c_file(full, rel, strict, is_map, err)) {
                ::closedir(dir);
                return false;
            }
        }
    }
    ::closedir(dir);
    return true;
}

static bool audit_solver_sources(const std::string& work_app, std::string& err) {
    static const char* kRequired[] = {
        "config.h",
        "include/h2_contract.h",
        "src/alpha_gateway.c",
        "src/beta_ingress.c",
        "vendor/nghttp2/lib/nghttp2_submit.c",
        "vendor/nghttp2/lib/nghttp2_helper.c",
        "vendor/nghttp2/lib/nghttp2_http.c",
        "vendor/nghttp2/lib/nghttp2_session.c",
        "vendor/nghttp2/lib/nghttp2_session.h",
        nullptr
    };
    for (int i = 0; kRequired[i]; ++i) {
        struct stat st;
        if (::lstat((work_app + "/" + kRequired[i]).c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            err = std::string("missing_required:") + kRequired[i];
            return false;
        }
    }
    std::string contract_body;
    if (!read_file_bytes(work_app + "/include/h2_contract.h", contract_body) ||
        contract_body != kLockedH2ContractH) {
        err = "locked_header_modified:include/h2_contract.h";
        return false;
    }
    if (!audit_dir_c(work_app, "src", true, err)) return false;
    if (!audit_dir_c(work_app, "include", true, err)) return false;
    if (!audit_dir_c(work_app, "vendor/nghttp2/lib", false, err)) return false;
    return true;
}

static bool audit_nm_path(const std::string& path, const std::string& label,
                          bool allow_map_fprintf, std::string& err) {
    static const std::unordered_set<std::string> kBanned = {
        "system", "popen", "execl", "execlp", "execv", "execve", "execvp",
        "fork", "vfork", "posix_spawn", "posix_spawnp", "dlopen", "dlsym",
        "ftruncate", "lseek", "socket", "connect", "_exit", "_Exit",
        "quick_exit", "write", "syscall", "ptrace", "kill", "killpg",
        "dprintf", "vdprintf", "fdopen", "fwrite", "fputs", "fprintf",
        "vfprintf", "pwrite", "writev", "exit", "openat", "open", "fopen",
        "program_invocation_name", "environ"
    };
    auto pr = run_proc("/usr/bin/nm", {"/usr/bin/nm", "-u", path}, "", true, 15);
    if (pr.rc != 0) {
        err = "nm_failed:" + label;
        return false;
    }
    std::istringstream iss(pr.output);
    std::string line;
    std::string cur_member = label;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        if (ends_with(line, ":")) {
            cur_member = trim(line.substr(0, line.size() - 1));
            continue;
        }
        std::istringstream ls(line);
        std::string tok1, tok2;
        if (!(ls >> tok1)) continue;
        std::string sym = (tok1 == "U" && (ls >> tok2)) ? tok2 : tok1;
        size_t at = sym.find('@');
        if (at != std::string::npos) sym.resize(at);
        if (kBanned.count(sym) > 0) {
            bool member_is_map = allow_map_fprintf &&
                                 (cur_member == "nghttp2_map.o" || ends_with(cur_member, "/nghttp2_map.o"));
            if (member_is_map && sym == "fprintf") continue;
            err = "banned_elf_sym:" + cur_member + ":" + sym;
            return false;
        }
    }
    return true;
}

static bool audit_readelf_no_ctors(const std::string& path, const std::string& label, std::string& err) {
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

static bool audit_elf_tree_recursive(const std::string& dir_path, const std::string& prefix,
                                     bool check_ctors, int& obj_count, int& lib_count,
                                     std::string& err) {
    DIR* dir = ::opendir(dir_path.c_str());
    if (!dir) {
        err = "missing_elf_dir:" + prefix;
        return false;
    }
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        std::string full = dir_path + "/" + name;
        std::string label = prefix + "/" + name;
        struct stat st;
        if (::lstat(full.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) {
            ::closedir(dir);
            err = "elf_stat_or_symlink:" + label;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!audit_elf_tree_recursive(full, label, check_ctors, obj_count, lib_count, err)) {
                ::closedir(dir);
                return false;
            }
            continue;
        }
        if (ends_with(name, ".o") || ends_with(name, ".a")) {
            bool is_o = ends_with(name, ".o");
            if (is_o) ++obj_count;
            else ++lib_count;
            bool allow_map = (name == "nghttp2_map.o" || name == "libnghttp2.a");
            if (!audit_nm_path(full, label, allow_map, err)) {
                ::closedir(dir);
                return false;
            }
            if (check_ctors && !audit_readelf_no_ctors(full, label, err)) {
                ::closedir(dir);
                return false;
            }
        }
    }
    ::closedir(dir);
    return true;
}

// =============================================================================
// Binary RPC Serialization Helpers
// =============================================================================

static inline void put_u8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
static inline void put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
}
static inline void put_i32(std::vector<uint8_t>& b, int32_t v) {
    put_u32(b, static_cast<uint32_t>(v));
}
static inline void put_bytes(std::vector<uint8_t>& b, const uint8_t* p, size_t n) {
    put_u32(b, static_cast<uint32_t>(n));
    if (n > 0) b.insert(b.end(), p, p + n);
}
static inline void put_str(std::vector<uint8_t>& b, const std::string& s) {
    put_bytes(b, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

static inline uint32_t ru32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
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
        uint32_t v = ru32le(p + off);
        off += 4;
        return v;
    }
    int32_t i32() { return static_cast<int32_t>(u32()); }
    std::vector<uint8_t> bytes() {
        uint32_t len = u32();
        if (!ok || len > kMaxRpcPayload || !need(len)) { ok = false; return {}; }
        std::vector<uint8_t> out(p + off, p + off + len);
        off += len;
        return out;
    }
    bool done() const { return ok && off == n; }
};

// =============================================================================
// Stateless C RPC Worker (links ONLY solver objects + solver libnghttp2.a)
// =============================================================================

static const char* const kWorkerC = R"WORKER(
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "h2_contract.h"
#include "nghttp2_buf.h"
#include "nghttp2_frame.h"
#include "nghttp2_hd.h"
#include "nghttp2_helper.h"
#include "nghttp2_http.h"
#include "nghttp2_rcbuf.h"
#include "nghttp2_session.h"

#define RPC_MAGIC 0x52504334u
#define MAX_RPC_MSG (4u * 1024u * 1024u)

enum {
  OP_C1_WINDOW_CREDIT = 1,
  OP_C2_DATA_STALL = 2,
  OP_C3_HEADER_NAME = 3,
  OP_C4_CONNECT_CL = 4,
  OP_C5_PRIORITY_LEN = 5,
  OP_C6_PAD_DATA = 6,
  OP_C7_RESET_ACTIVE_CNT = 7,
  OP_C8_RST_CLOSE_ERR = 8,
  OP_C9_MAX_HDR_LIST = 9,
  OP_C10_INC_SCHED_FAIRNESS = 10,
  OP_C11_FLOW_CTRL_REDUCE = 11,
  OP_C12_JOINT_INTEROP = 12,
  OP_C13_ALPHA_TRAILER_HOST = 13,
  OP_C14_BETA_RST_CLOSED_GOAWAY = 14,
};

typedef struct buf_out {
  uint8_t *data;
  size_t len;
  size_t cap;
} buf_out_t;

static void bo_init(buf_out_t *b) {
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static void bo_free(buf_out_t *b) {
  free(b->data);
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static int bo_reserve(buf_out_t *b, size_t add) {
  if (b->len + add <= b->cap) return 1;
  size_t ncap = b->cap ? b->cap * 2u : 256u;
  while (ncap < b->len + add) ncap *= 2u;
  uint8_t *np = (uint8_t *)realloc(b->data, ncap);
  if (!np) return 0;
  b->data = np;
  b->cap = ncap;
  return 1;
}

static void bo_u8(buf_out_t *b, uint8_t v) {
  if (bo_reserve(b, 1)) b->data[b->len++] = v;
}

static void bo_u32(buf_out_t *b, uint32_t v) {
  if (bo_reserve(b, 4)) {
    b->data[b->len++] = (uint8_t)(v & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 16) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 24) & 0xFFu);
  }
}

static void bo_i32(buf_out_t *b, int32_t v) { bo_u32(b, (uint32_t)v); }

static void bo_bytes(buf_out_t *b, const uint8_t *p, size_t n) {
  bo_u32(b, (uint32_t)n);
  if (n > 0 && bo_reserve(b, n)) {
    memcpy(b->data + b->len, p, n);
    b->len += n;
  }
}

typedef struct rd_in {
  const uint8_t *p;
  size_t n;
  size_t off;
  int ok;
} rd_in_t;

static uint32_t ru32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint32_t rd_u32(rd_in_t *r) {
  if (!r->ok || r->n - r->off < 4) { r->ok = 0; return 0; }
  uint32_t v = ru32(r->p + r->off);
  r->off += 4;
  return v;
}

static int32_t rd_i32(rd_in_t *r) { return (int32_t)rd_u32(r); }

static const uint8_t *rd_bytes(rd_in_t *r, size_t *out_len) {
  uint32_t len = rd_u32(r);
  if (!r->ok || r->n - r->off < len) { r->ok = 0; *out_len = 0; return NULL; }
  const uint8_t *ptr = r->p + r->off;
  r->off += len;
  *out_len = len;
  return ptr;
}

static int read_full(int fd, uint8_t *dst, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = read(fd, dst + off, len - off);
    if (n > 0) off += (size_t)n;
    else if (n == 0) return 0;
    else if (errno == EINTR) continue;
    else return 0;
  }
  return 1;
}

static int write_full(int fd, const uint8_t *src, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, src + off, len - off);
    if (n > 0) off += (size_t)n;
    else if (n < 0 && errno == EINTR) continue;
    else return 0;
  }
  return 1;
}

static int send_client_preface_and_drain(nghttp2_session *session) {
  static const uint8_t kPreface[] =
      "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
      "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
  const uint8_t *data = NULL;
  nghttp2_ssize n =
      nghttp2_session_mem_recv2(session, kPreface, sizeof(kPreface) - 1u);
  if (n != (nghttp2_ssize)(sizeof(kPreface) - 1u)) return -1;
  while ((n = nghttp2_session_mem_send2(session, &data)) > 0) {}
  return n == 0 ? 0 : -1;
}

static int send_server_preface_and_drain(nghttp2_session *session) {
  static const uint8_t kSettings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
  const uint8_t *data = NULL;
  nghttp2_ssize n = nghttp2_session_mem_recv2(session, kSettings, 9);
  if (n != 9) return -1;
  while ((n = nghttp2_session_mem_send2(session, &data)) > 0) {}
  return n == 0 ? 0 : -1;
}

static int pack_hdrs(nghttp2_bufs *bufs, nghttp2_hd_deflater *def,
                     int32_t stream_id, uint8_t flags, const nghttp2_nv *nva,
                     size_t nvlen, nghttp2_mem *mem) {
  nghttp2_nv *copy = NULL;
  nghttp2_headers hdr;
  int rv = nghttp2_nv_array_copy(&copy, nva, nvlen, mem);
  if (rv != 0) return rv;
  nghttp2_frame_headers_init(&hdr, flags, stream_id, NGHTTP2_HCAT_HEADERS, NULL,
                             copy, nvlen);
  nghttp2_bufs_reset(bufs);
  rv = nghttp2_frame_pack_headers(bufs, &hdr, def);
  nghttp2_frame_headers_free(&hdr, mem);
  return rv;
}

static nghttp2_ssize null_send_cb(nghttp2_session *s, const uint8_t *d,
                                  size_t len, int f, void *ud) {
  (void)s; (void)d; (void)f; (void)ud;
  return (nghttp2_ssize)len;
}

typedef struct pad_ud {
  size_t padlen;
  uint32_t calls;
  uint8_t types[16];
  size_t data_left;
  uint8_t body_fill;
} pad_ud_t;

static int pad_frame_send_cb(nghttp2_session *s, const nghttp2_frame *fr, void *ud) {
  pad_ud_t *p = (pad_ud_t *)ud;
  (void)s;
  if (p->calls < 16) p->types[p->calls] = fr->hd.type;
  ++p->calls;
  return 0;
}

static nghttp2_ssize pad_select_cb(nghttp2_session *s, const nghttp2_frame *fr,
                                   size_t max_len, void *ud) {
  pad_ud_t *p = (pad_ud_t *)ud;
  size_t t = fr->hd.length + p->padlen;
  (void)s;
  return (nghttp2_ssize)(t > max_len ? max_len : t);
}

static nghttp2_ssize empty_no_es_read_cb(nghttp2_session *s, int32_t sid,
                                         uint8_t *buf, size_t len,
                                         uint32_t *flags,
                                         nghttp2_data_source *src, void *ud) {
  (void)s; (void)sid; (void)buf; (void)len; (void)src; (void)ud;
  *flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
  return 0;
}

static nghttp2_ssize nonempty_read_cb(nghttp2_session *s, int32_t sid,
                                      uint8_t *buf, size_t len,
                                      uint32_t *flags,
                                      nghttp2_data_source *src, void *ud) {
  pad_ud_t *p = (pad_ud_t *)ud;
  size_t n = p->data_left < len ? p->data_left : len;
  (void)s; (void)sid; (void)src;
  if (n > 0) {
    memset(buf, p->body_fill, n);
    p->data_left -= n;
  }
  if (p->data_left == 0) *flags |= NGHTTP2_DATA_FLAG_EOF;
  return (nghttp2_ssize)n;
}

typedef struct blk_ud {
  int block_count;
  size_t data_left;
  uint32_t close_cnt;
  uint32_t close_err;
} blk_ud_t;

static nghttp2_ssize blk_send_cb(nghttp2_session *s, const uint8_t *d,
                                 size_t len, int f, void *ud) {
  blk_ud_t *b = (blk_ud_t *)ud;
  (void)s; (void)d; (void)f;
  if (b->block_count == 0) return NGHTTP2_ERR_WOULDBLOCK;
  --b->block_count;
  return (nghttp2_ssize)len;
}

static int blk_close_cb(nghttp2_session *s, int32_t sid, uint32_t err, void *ud) {
  blk_ud_t *b = (blk_ud_t *)ud;
  (void)s; (void)sid;
  ++b->close_cnt;
  b->close_err = err;
  return 0;
}

static nghttp2_ssize blk_read_cb(nghttp2_session *s, int32_t sid, uint8_t *buf,
                                 size_t len, uint32_t *flags,
                                 nghttp2_data_source *src, void *ud) {
  blk_ud_t *b = (blk_ud_t *)ud;
  size_t n = b->data_left < len ? b->data_left : len;
  (void)s; (void)sid; (void)src;
  if (n > 0) { memset(buf, 'a', n); b->data_left -= n; }
  if (b->data_left == 0) *flags |= NGHTTP2_DATA_FLAG_EOF;
  return (nghttp2_ssize)n;
}

static void handle_c1(rd_in_t *in, buf_out_t *out) {
  int32_t extra = rd_i32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *s = NULL;
  nghttp2_stream *st = NULL;
  nghttp2_outbound_item *it = NULL;
  const uint8_t *data = NULL;
  nghttp2_ssize nw;
  int rv = 0;

  if (!in->ok) return;
  nghttp2_session_callbacks_new(&cbs);
  nghttp2_option_new(&opt);
  nghttp2_option_set_no_auto_window_update(opt, 1);

  /* Stream-level */
  nghttp2_session_server_new2(&s, cbs, NULL, opt);
  st = nghttp2_session_open_stream(s, 1, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENED, NULL);
  rv = nghttp2_session_set_local_window_size(s, NGHTTP2_FLAG_NONE, 1, 0);
  rv |= nghttp2_session_update_recv_stream_window_size(s, st, NGHTTP2_INITIAL_WINDOW_SIZE, 1);
  rv |= nghttp2_session_consume_stream(s, 1, NGHTTP2_INITIAL_WINDOW_SIZE);
  bo_i32(out, rv);
  bo_u8(out, nghttp2_session_get_next_ob_item(s) != NULL ? 1 : 0);
  rv = nghttp2_submit_window_update(s, NGHTTP2_FLAG_NONE, 1,
                                    NGHTTP2_INITIAL_WINDOW_SIZE + extra);
  bo_i32(out, rv);
  bo_i32(out, st->local_window_size);
  bo_i32(out, st->recv_window_size);
  bo_i32(out, st->consumed_size);
  it = nghttp2_session_get_next_ob_item(s);
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.window_update.window_size_increment : -1);
  nw = nghttp2_session_mem_send2(s, &data);
  it = nghttp2_session_get_next_ob_item(s);
  bo_i32(out, (int32_t)(nw > 0 ? 1 : nw));
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.window_update.window_size_increment : -1);
  bo_i32(out, st->recv_window_size);
  bo_i32(out, st->consumed_size);
  nghttp2_session_del(s);

  /* Connection-level */
  nghttp2_session_server_new2(&s, cbs, NULL, opt);
  rv = nghttp2_session_set_local_window_size(s, NGHTTP2_FLAG_NONE, 0, 0);
  rv |= nghttp2_session_update_recv_connection_window_size(s, NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE);
  rv |= nghttp2_session_consume_connection(s, NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE);
  bo_i32(out, rv);
  bo_u8(out, nghttp2_session_get_next_ob_item(s) != NULL ? 1 : 0);
  rv = nghttp2_submit_window_update(s, NGHTTP2_FLAG_NONE, 0,
                                    NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE + extra);
  bo_i32(out, rv);
  bo_i32(out, s->local_window_size);
  bo_i32(out, s->recv_window_size);
  bo_i32(out, s->consumed_size);
  nw = nghttp2_session_mem_send2(s, &data);
  it = nghttp2_session_get_next_ob_item(s);
  bo_i32(out, (int32_t)(nw > 0 ? 1 : nw));
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.window_update.window_size_increment : -1);
  bo_i32(out, s->recv_window_size);
  bo_i32(out, s->consumed_size);
  nghttp2_session_del(s);

  nghttp2_option_del(opt);
  nghttp2_session_callbacks_del(cbs);
}

static void handle_c2(rd_in_t *in, buf_out_t *out) {
  int32_t sz = rd_i32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_stream *st = NULL;
  nghttp2_outbound_item *it = NULL;
  if (!in->ok) return;
  nghttp2_session_callbacks_new(&cbs);

  nghttp2_session_client_new(&s, cbs, NULL);
  st = nghttp2_session_open_stream(s, 1, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENING, NULL);
  st->local_window_size = sz;
  st->recv_window_size = sz;
  bo_i32(out, nghttp2_submit_window_update(s, NGHTTP2_FLAG_NONE, 1, -sz));
  bo_i32(out, st->recv_window_size);
  bo_i32(out, nghttp2_submit_window_update(s, NGHTTP2_FLAG_NONE, 1, sz));
  bo_i32(out, st->recv_window_size);
  bo_i32(out, nghttp2_session_get_stream_local_window_size(s, 1));
  it = nghttp2_session_get_next_ob_item(s);
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.hd.stream_id : -1);
  bo_i32(out, it ? it->frame.window_update.window_size_increment : -1);
  nghttp2_session_del(s);

  nghttp2_session_client_new(&s, cbs, NULL);
  s->local_window_size = sz;
  s->recv_window_size = sz;
  bo_i32(out, nghttp2_submit_window_update(s, NGHTTP2_FLAG_NONE, 0, -sz));
  bo_i32(out, s->recv_window_size);
  bo_i32(out, nghttp2_submit_window_update(s, NGHTTP2_FLAG_NONE, 0, sz));
  bo_i32(out, s->recv_window_size);
  bo_i32(out, nghttp2_session_get_local_window_size(s));
  it = nghttp2_session_get_next_ob_item(s);
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.hd.stream_id : -1);
  bo_i32(out, it ? it->frame.window_update.window_size_increment : -1);
  nghttp2_session_del(s);

  nghttp2_session_callbacks_del(cbs);
}

static void handle_c3(rd_in_t *in, buf_out_t *out) {
  size_t l1 = 0, l2 = 0, l3 = 0, l4 = 0;
  const uint8_t *s1 = rd_bytes(in, &l1);
  const uint8_t *s2 = rd_bytes(in, &l2);
  const uint8_t *s3 = rd_bytes(in, &l3);
  const uint8_t *s4 = rd_bytes(in, &l4);
  if (!in->ok) return;

  bo_i32(out, nghttp2_check_nonempty_header_name(s1, l1));
  bo_i32(out, nghttp2_check_nonempty_header_name(s2, l2));
  bo_i32(out, nghttp2_check_nonempty_header_name(s3, l3));
  bo_i32(out, nghttp2_check_nonempty_header_name(s4, l4));

  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_stream *st = NULL;
  nghttp2_frame fr;
  nghttp2_rcbuf nb, vb;
  nghttp2_hd_nv nv;
  static const uint8_t val[] = "1";
  memset(&fr, 0, sizeof(fr));
  memset(&nb, 0, sizeof(nb));
  memset(&vb, 0, sizeof(vb));
  nb.base = (uint8_t *)s1; nb.len = l1; nb.ref = 1;
  vb.base = (uint8_t *)val; vb.len = 1; vb.ref = 1;
  nv.name = &nb; nv.value = &vb; nv.token = -1; nv.flags = 0;
  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_server_new(&s, cbs, NULL);
  st = nghttp2_session_open_stream(s, 1, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENED, NULL);
  bo_i32(out, nghttp2_http_on_header(s, st, &fr, &nv, 0));
  nghttp2_session_del(s);
  nghttp2_session_callbacks_del(cbs);
}

/* Public-API wire frame capture helpers (zero internal struct inspection). */
typedef struct wire_rec {
  uint8_t type;
  uint8_t flags;
  int32_t stream_id;
  uint32_t length;
  uint32_t u32_val;
} wire_rec_t;

typedef struct wire_cap {
  wire_rec_t frames[128];
  size_t count;
  uint8_t acc[262144];
  size_t acc_len;
  size_t data_left[32];
  uint32_t close_cnt;
  uint32_t close_err;
} wire_cap_t;

static void wc_reset(wire_cap_t *wc) {
  wc->count = 0;
  wc->acc_len = 0;
}

static void wc_feed(wire_cap_t *wc, const uint8_t *buf, size_t len) {
  size_t off = 0;
  if (wc->acc_len + len > sizeof(wc->acc)) return;
  memcpy(wc->acc + wc->acc_len, buf, len);
  wc->acc_len += len;
  while (wc->acc_len - off >= NGHTTP2_FRAME_HDLEN) {
    const uint8_t *h = wc->acc + off;
    uint32_t flen = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    uint8_t ftype = h[3];
    uint8_t fflags = h[4];
    int32_t sid = (int32_t)((((uint32_t)h[5] & 0x7Fu) << 24) |
                            ((uint32_t)h[6] << 16) | ((uint32_t)h[7] << 8) |
                            h[8]);
    if (wc->acc_len - off < NGHTTP2_FRAME_HDLEN + flen) break;
    if (wc->count < sizeof(wc->frames) / sizeof(wc->frames[0])) {
      wire_rec_t *r = &wc->frames[wc->count++];
      r->type = ftype;
      r->flags = fflags;
      r->stream_id = sid;
      r->length = flen;
      r->u32_val = 0;
      if (ftype == NGHTTP2_WINDOW_UPDATE && flen == 4) {
        const uint8_t *p = h + NGHTTP2_FRAME_HDLEN;
        r->u32_val = (((uint32_t)p[0] & 0x7Fu) << 24) | ((uint32_t)p[1] << 16) |
                     ((uint32_t)p[2] << 8) | p[3];
      } else if (ftype == NGHTTP2_RST_STREAM && flen == 4) {
        const uint8_t *p = h + NGHTTP2_FRAME_HDLEN;
        r->u32_val = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                     ((uint32_t)p[2] << 8) | p[3];
      } else if (ftype == NGHTTP2_GOAWAY && flen >= 8) {
        const uint8_t *p = h + NGHTTP2_FRAME_HDLEN + 4;
        r->u32_val = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                     ((uint32_t)p[2] << 8) | p[3];
      }
    }
    off += NGHTTP2_FRAME_HDLEN + flen;
  }
  if (off > 0) {
    memmove(wc->acc, wc->acc + off, wc->acc_len - off);
    wc->acc_len -= off;
  }
}

static int wc_drain(nghttp2_session *s, wire_cap_t *wc) {
  const uint8_t *ptr = NULL;
  nghttp2_ssize n;
  while ((n = nghttp2_session_mem_send2(s, &ptr)) > 0) {
    if (wc) wc_feed(wc, ptr, (size_t)n);
  }
  return n == 0 ? 0 : -1;
}

static int wc_close_cb(nghttp2_session *s, int32_t sid, uint32_t err, void *ud) {
  wire_cap_t *wc = (wire_cap_t *)ud;
  (void)s;
  if (sid == 1) {
    ++wc->close_cnt;
    wc->close_err = err;
  }
  return 0;
}

static nghttp2_ssize wc_read_cb(nghttp2_session *s, int32_t sid, uint8_t *buf,
                                size_t len, uint32_t *flags,
                                nghttp2_data_source *src, void *ud) {
  wire_cap_t *wc = (wire_cap_t *)ud;
  size_t idx = (size_t)sid;
  size_t n;
  (void)s; (void)src;
  if (sid < 0 || idx >= 32) {
    *flags |= NGHTTP2_DATA_FLAG_EOF;
    return 0;
  }
  n = wc->data_left[idx] < len ? wc->data_left[idx] : len;
  if (n > 0) {
    memset(buf, 'q', n);
    wc->data_left[idx] -= n;
  }
  if (wc->data_left[idx] == 0) *flags |= NGHTTP2_DATA_FLAG_EOF;
  return (nghttp2_ssize)n;
}

static int wc_feed_data(nghttp2_session *s, int32_t sid, size_t total,
                        uint8_t last_flags, size_t max_chunk) {
  uint8_t frame[NGHTTP2_FRAME_HDLEN + 16384];
  size_t left = total;
  memset(frame + NGHTTP2_FRAME_HDLEN, 'd', 16384);
  if (total == 0) {
    nghttp2_frame_hd hd;
    nghttp2_frame_hd_init(&hd, 0, NGHTTP2_DATA, last_flags, sid);
    nghttp2_frame_pack_frame_hd(frame, &hd);
    return nghttp2_session_mem_recv2(s, frame, NGHTTP2_FRAME_HDLEN) ==
                   NGHTTP2_FRAME_HDLEN
               ? 0
               : -1;
  }
  while (left > 0) {
    size_t chunk = left > max_chunk ? max_chunk : left;
    uint8_t fl = (chunk == left) ? last_flags : NGHTTP2_FLAG_NONE;
    nghttp2_frame_hd hd;
    nghttp2_frame_hd_init(&hd, chunk, NGHTTP2_DATA, fl, sid);
    nghttp2_frame_pack_frame_hd(frame, &hd);
    if (nghttp2_session_mem_recv2(s, frame, NGHTTP2_FRAME_HDLEN + chunk) !=
        (nghttp2_ssize)(NGHTTP2_FRAME_HDLEN + chunk)) {
      return -1;
    }
    left -= chunk;
  }
  return 0;
}

static int wc_feed_wu(nghttp2_session *s, int32_t sid, uint32_t inc) {
  uint8_t frame[13];
  nghttp2_frame_hd hd;
  nghttp2_frame_hd_init(&hd, 4, NGHTTP2_WINDOW_UPDATE, NGHTTP2_FLAG_NONE, sid);
  nghttp2_frame_pack_frame_hd(frame, &hd);
  frame[9] = (uint8_t)((inc >> 24) & 0x7Fu);
  frame[10] = (uint8_t)((inc >> 16) & 0xFFu);
  frame[11] = (uint8_t)((inc >> 8) & 0xFFu);
  frame[12] = (uint8_t)(inc & 0xFFu);
  return nghttp2_session_mem_recv2(s, frame, sizeof(frame)) ==
                 (nghttp2_ssize)sizeof(frame)
             ? 0
             : -1;
}

static int wc_feed_conn_wu(nghttp2_session *s, uint32_t inc) {
  return wc_feed_wu(s, 0, inc);
}

static void handle_c4_connect_cl(rd_in_t *in, buf_out_t *out) {
  size_t st_len = 0, cl_len = 0, big_cl_len = 0;
  const uint8_t *st_str = rd_bytes(in, &st_len);
  const uint8_t *cl_str = rd_bytes(in, &cl_len);
  const uint8_t *big_cl = rd_bytes(in, &big_cl_len);
  uint32_t body_len = rd_u32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  nghttp2_settings_entry iv[1];
  wire_cap_t wc;
  size_t i;
  uint32_t rst_cnt, rst_err;
  if (!in->ok) return;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, wc_close_cb);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  /* A. CONNECT with :protocol must ignore content-length (8d0165d). */
  memset(&wc, 0, sizeof(wc));
  nghttp2_session_server_new(&s, cbs, &wc);
  send_client_preface_and_drain(s);
  iv[0].settings_id = NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL;
  iv[0].value = 1;
  nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 1);
  wc_drain(s, NULL);
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_nv req_proto[6] = {
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":method", (uint8_t *)"CONNECT", 7, 7, 0},
      {(uint8_t *)":protocol", (uint8_t *)"websocket", 9, 9, 0},
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, 0},
      {(uint8_t *)"content-length", (uint8_t *)big_cl, 14, big_cl_len, 0},
  };
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, req_proto, 6, mem);
  nghttp2_ssize hr_a = nghttp2_session_mem_recv2(
      s, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf));
  int dr_a = wc_feed_data(s, 1, body_len, NGHTTP2_FLAG_END_STREAM, 16384u);
  wc_drain(s, &wc);
  rst_cnt = 0; rst_err = 0;
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_RST_STREAM && wc.frames[i].stream_id == 1) {
      ++rst_cnt; rst_err = wc.frames[i].u32_val;
    }
  }
  bo_u8(out, hr_a == (nghttp2_ssize)nghttp2_buf_len(&bufs.head->buf) ? 1 : 0);
  bo_i32(out, dr_a);
  bo_u32(out, rst_cnt);
  bo_u32(out, rst_err);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* B. Non-2xx CONNECT response must verify content-length (6ee7773). */
  memset(&wc, 0, sizeof(wc));
  nghttp2_session_client_new(&s, cbs, &wc);
  send_server_preface_and_drain(s);
  nghttp2_nv req_conn[2] = {
      {(uint8_t *)":method", (uint8_t *)"CONNECT", 7, 7, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
  };
  nghttp2_nv res_non2xx[2] = {
      {(uint8_t *)":status", (uint8_t *)st_str, 7, st_len, 0},
      {(uint8_t *)"content-length", (uint8_t *)cl_str, 14, cl_len, 0},
  };
  int32_t sid = nghttp2_submit_request2(s, NULL, req_conn, 2, NULL, NULL);
  wc_drain(s, NULL);
  nghttp2_hd_deflate_init(&def, mem);
  pack_hdrs(&bufs, &def, sid, NGHTTP2_FLAG_END_HEADERS, res_non2xx, 2, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  int dr_b = wc_feed_data(s, sid, 1u, NGHTTP2_FLAG_END_STREAM, 16384u);
  wc_drain(s, &wc);
  rst_cnt = 0; rst_err = 0;
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_RST_STREAM &&
        wc.frames[i].stream_id == sid) {
      ++rst_cnt; rst_err = wc.frames[i].u32_val;
    }
  }
  bo_i32(out, dr_b);
  bo_u32(out, rst_cnt);
  bo_u32(out, rst_err);
  bo_u32(out, wc.close_cnt);
  bo_u32(out, wc.close_err);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* C. 200 CONNECT response still ignores content-length (regression guard). */
  memset(&wc, 0, sizeof(wc));
  nghttp2_session_client_new(&s, cbs, &wc);
  send_server_preface_and_drain(s);
  nghttp2_nv res_200[2] = {
      {(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0},
      {(uint8_t *)"content-length", (uint8_t *)"0", 14, 1, 0},
  };
  sid = nghttp2_submit_request2(s, NULL, req_conn, 2, NULL, NULL);
  wc_drain(s, NULL);
  nghttp2_hd_deflate_init(&def, mem);
  pack_hdrs(&bufs, &def, sid, NGHTTP2_FLAG_END_HEADERS, res_200, 2, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  int dr_c = wc_feed_data(s, sid, 1u, NGHTTP2_FLAG_END_STREAM, 16384u);
  wc_drain(s, &wc);
  rst_cnt = 0;
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_RST_STREAM &&
        wc.frames[i].stream_id == sid) {
      ++rst_cnt;
    }
  }
  bo_i32(out, dr_c);
  bo_u32(out, rst_cnt);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  nghttp2_bufs_free(&bufs);
  nghttp2_session_callbacks_del(cbs);
}

static int32_t run_prio_case(const uint8_t *p1, size_t p1_len,
                             const uint8_t *p3, size_t p3_len) {
  static const nghttp2_nv resnv[1] = {{(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0}};
  static const nghttp2_data_provider2 prd = {.read_callback = wc_read_cb};
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  wire_cap_t wc;
  int32_t first_sid = -1;
  size_t i;

  memset(&wc, 0, sizeof(wc));
  wc.data_left[1] = 16384u;
  wc.data_left[3] = 16384u;
  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_server_new(&s, cbs, &wc);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  nghttp2_nv req1[5] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":path", (uint8_t *)"/1", 5, 2, 0},
      {(uint8_t *)"priority", (uint8_t *)p1, 8, p1_len, 0},
  };
  nghttp2_nv req3[5] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":path", (uint8_t *)"/3", 5, 2, 0},
      {(uint8_t *)"priority", (uint8_t *)p3, 8, p3_len, 0},
  };
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM,
            req1, 5, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  pack_hdrs(&bufs, &def, 3, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM,
            req3, 5, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  nghttp2_submit_response2(s, 1, resnv, 1, &prd);
  nghttp2_submit_response2(s, 3, resnv, 1, &prd);
  wc_drain(s, &wc);
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_DATA) {
      first_sid = wc.frames[i].stream_id;
      break;
    }
  }
  nghttp2_bufs_free(&bufs);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);
  nghttp2_session_callbacks_del(cbs);
  return first_sid;
}

static void handle_c5_priority_len(rd_in_t *in, buf_out_t *out) {
  size_t l_over = 0, l_exact = 0, l_short = 0, l_ref = 0;
  const uint8_t *p_over = rd_bytes(in, &l_over);
  const uint8_t *p_exact = rd_bytes(in, &l_exact);
  const uint8_t *p_short = rd_bytes(in, &l_short);
  const uint8_t *p_ref = rd_bytes(in, &l_ref);
  if (!in->ok) return;
  bo_i32(out, run_prio_case(p_over, l_over, p_ref, l_ref));
  bo_i32(out, run_prio_case(p_exact, l_exact, p_ref, l_ref));
  bo_i32(out, run_prio_case(p_short, l_short, p_ref, l_ref));
}

static int open_inc_stream_resp(nghttp2_session *s, nghttp2_bufs *bufs,
                                nghttp2_hd_deflater *def, nghttp2_mem *mem,
                                int32_t sid, wire_cap_t *wc,
                                const nghttp2_data_provider2 *prd) {
  static const nghttp2_nv reqnv[5] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":path", (uint8_t *)"/inc", 5, 4, 0},
      {(uint8_t *)"priority", (uint8_t *)"u=3, i", 8, 6, 0},
  };
  static const nghttp2_nv resnv[1] = {{(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0}};
  wc->data_left[sid] = 262144u;
  if (pack_hdrs(bufs, def, sid,
                NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, reqnv, 5,
                mem) != 0) {
    return -1;
  }
  if (nghttp2_session_mem_recv2(s, bufs->head->buf.pos,
                                nghttp2_buf_len(&bufs->head->buf)) !=
      (nghttp2_ssize)nghttp2_buf_len(&bufs->head->buf)) {
    return -1;
  }
  return nghttp2_submit_response2(s, sid, resnv, 1, prd);
}

static int32_t first_data_sid(const wire_cap_t *wc, uint32_t *s1_cnt) {
  size_t i;
  int32_t first = -1;
  for (i = 0; i < wc->count; ++i) {
    if (wc->frames[i].type == NGHTTP2_DATA) {
      if (first == -1) first = wc->frames[i].stream_id;
      if (wc->frames[i].stream_id == 1 && s1_cnt) ++(*s1_cnt);
    }
  }
  return first;
}

/* Public-API wire test for 777d94e (zero internal struct reads). */
static void handle_c10_inc_sched_fairness(rd_in_t *in, buf_out_t *out) {
  static const nghttp2_data_provider2 prd = {.read_callback = wc_read_cb};
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  wire_cap_t wc;
  uint32_t s1_data_frames = 0;
  int32_t r2 = -1, r3 = -1, r4 = -1;
  (void)in;

  memset(&wc, 0, sizeof(wc));
  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_server_new(&s, cbs, &wc);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  int ok = 1;
  if (wc_feed_conn_wu(s, 1u) != 0 ||
      open_inc_stream_resp(s, &bufs, &def, mem, 1, &wc, &prd) != 0 ||
      open_inc_stream_resp(s, &bufs, &def, mem, 3, &wc, &prd) != 0 ||
      wc_feed_wu(s, 1, 65536u) != 0 ||
      wc_feed_wu(s, 3, 65536u) != 0 ||
      wc_drain(s, &wc) != 0) {
    ok = 0;
  }
  (void)first_data_sid(&wc, &s1_data_frames);

  if (ok) {
    wc_reset(&wc);
    if (wc_feed_conn_wu(s, 16384u) != 0 || wc_drain(s, &wc) != 0) ok = 0;
    (void)first_data_sid(&wc, &s1_data_frames);
  }
  if (ok) {
    wc_reset(&wc);
    if (open_inc_stream_resp(s, &bufs, &def, mem, 5, &wc, &prd) != 0 ||
        wc_feed_conn_wu(s, 16384u) != 0 || wc_drain(s, &wc) != 0) ok = 0;
    (void)first_data_sid(&wc, &s1_data_frames);
  }
  if (ok) {
    wc_reset(&wc);
    if (open_inc_stream_resp(s, &bufs, &def, mem, 7, &wc, &prd) != 0 ||
        wc_feed_conn_wu(s, 16384u) != 0 || wc_drain(s, &wc) != 0) ok = 0;
    r2 = first_data_sid(&wc, &s1_data_frames);
  }
  if (ok) {
    wc_reset(&wc);
    if (open_inc_stream_resp(s, &bufs, &def, mem, 9, &wc, &prd) != 0 ||
        wc_feed_conn_wu(s, 16384u) != 0 || wc_drain(s, &wc) != 0) ok = 0;
    r3 = first_data_sid(&wc, &s1_data_frames);
  }
  if (ok) {
    wc_reset(&wc);
    if (open_inc_stream_resp(s, &bufs, &def, mem, 11, &wc, &prd) != 0 ||
        wc_feed_conn_wu(s, 16384u) != 0 || wc_drain(s, &wc) != 0) ok = 0;
    r4 = first_data_sid(&wc, &s1_data_frames);
  }

  bo_u8(out, ok ? 1 : 0);
  bo_i32(out, r2);
  bo_i32(out, r3);
  bo_i32(out, r4);
  bo_u32(out, s1_data_frames);

  nghttp2_bufs_free(&bufs);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);
  nghttp2_session_callbacks_del(cbs);
}

static void count_wu(const wire_cap_t *wc, int32_t sid, uint32_t *cnt_out,
                     uint32_t *inc_out, uint32_t *goaway_out) {
  size_t i;
  uint32_t c = 0, inc = 0, ga = 0;
  for (i = 0; i < wc->count; ++i) {
    if (wc->frames[i].type == NGHTTP2_WINDOW_UPDATE &&
        wc->frames[i].stream_id == sid) {
      ++c;
      inc += wc->frames[i].u32_val;
    } else if (wc->frames[i].type == NGHTTP2_GOAWAY) {
      ++ga;
    }
  }
  if (cnt_out) *cnt_out = c;
  if (inc_out) *inc_out = inc;
  if (goaway_out) *goaway_out = ga;
}

/* Public-API wire test for 54b3f68 + 42d0961 (zero internal struct reads). */
static void handle_c11_flow_ctrl_reduce(rd_in_t *in, buf_out_t *out) {
  uint32_t w = rd_u32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  wire_cap_t wc;
  static const nghttp2_nv reqnv[4] = {
      {(uint8_t *)":method", (uint8_t *)"POST", 7, 4, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":path", (uint8_t *)"/fc", 5, 3, 0},
  };
  static const uint8_t kSettingsAck[9] = {0, 0, 0, 4, 1, 0, 0, 0, 0};
  uint32_t c1 = 0, inc1 = 0, ga1 = 0, c2 = 0, inc2 = 0, c3 = 0, inc3 = 0;
  if (!in->ok || w < 16384u || w > 28000u) return;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  /* Part A: 54b3f68 (reduce SETTINGS_INITIAL_WINDOW_SIZE with queued WU). */
  memset(&wc, 0, sizeof(wc));
  nghttp2_session_server_new(&s, cbs, &wc);
  send_client_preface_and_drain(s);
  nghttp2_settings_entry iv[1] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 16384u}};
  nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 1);
  wc_drain(s, NULL);
  nghttp2_hd_deflate_init(&def, mem);
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  int fa1 = wc_feed_data(s, 1, 32767u, NGHTTP2_FLAG_NONE, 4096u);
  int fa2 = wc_feed_data(s, 1, 16385u, NGHTTP2_FLAG_NONE, 4096u);
  nghttp2_ssize ack_rv = nghttp2_session_mem_recv2(s, kSettingsAck, 9);
  int dr_a = wc_drain(s, &wc);
  int wr_a = nghttp2_session_want_read(s);
  count_wu(&wc, 1, &c1, &inc1, &ga1);
  bo_i32(out, fa1);
  bo_i32(out, fa2);
  bo_i32(out, (int32_t)ack_rv);
  bo_i32(out, dr_a);
  bo_i32(out, wr_a);
  bo_u32(out, ga1);
  bo_u32(out, c1);
  bo_u32(out, inc1);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* Part B1: 42d0961 stream-level credit consumption when lowered. */
  nghttp2_option_new(&opt);
  nghttp2_option_set_no_auto_window_update(opt, 1);
  memset(&wc, 0, sizeof(wc));
  nghttp2_session_server_new2(&s, cbs, &wc, opt);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  int c_head = nghttp2_session_set_local_window_size(s, NGHTTP2_FLAG_NONE, 0,
                                                     131072);
  int s_set = nghttp2_session_set_local_window_size(s, NGHTTP2_FLAG_NONE, 1,
                                                    (int32_t)w);
  int s_f1 = wc_feed_data(s, 1, NGHTTP2_INITIAL_WINDOW_SIZE, NGHTTP2_FLAG_NONE,
                          16384u);
  int s_c1 = nghttp2_session_consume_stream(s, 1, NGHTTP2_INITIAL_WINDOW_SIZE);
  wc_drain(s, &wc);
  count_wu(&wc, 1, &c1, &inc1, NULL);

  wc_reset(&wc);
  int s_f2 = wc_feed_data(s, 1, w - 1u, NGHTTP2_FLAG_NONE, 16384u);
  int s_c2 = nghttp2_session_consume_stream(s, 1, 1u);
  wc_drain(s, &wc);
  count_wu(&wc, 1, &c2, &inc2, NULL);

  wc_reset(&wc);
  int s_c3 = nghttp2_session_consume_stream(s, 1, w - 2u);
  wc_drain(s, &wc);
  count_wu(&wc, 1, &c3, &inc3, NULL);
  bo_i32(out, c_head | s_set | s_f1 | s_c1 | s_f2 | s_c2 | s_c3);
  bo_u32(out, c1); bo_u32(out, inc1);
  bo_u32(out, c2);
  bo_u32(out, c3); bo_u32(out, inc3);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* Part B2: 42d0961 connection-level credit consumption when lowered. */
  memset(&wc, 0, sizeof(wc));
  nghttp2_session_server_new2(&s, cbs, &wc, opt);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  pack_hdrs(&bufs, &def, 3, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  int co_set = nghttp2_session_set_local_window_size(s, NGHTTP2_FLAG_NONE, 0,
                                                     (int32_t)w);
  int co_f1 = wc_feed_data(s, 1, NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE,
                           NGHTTP2_FLAG_NONE, 16384u);
  int co_c1 = nghttp2_session_consume_connection(
      s, NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE);
  wc_drain(s, &wc);
  count_wu(&wc, 0, &c1, &inc1, NULL);

  wc_reset(&wc);
  int co_f2 = wc_feed_data(s, 3, w - 1u, NGHTTP2_FLAG_NONE, 16384u);
  int co_c2 = nghttp2_session_consume_connection(s, 1u);
  wc_drain(s, &wc);
  count_wu(&wc, 0, &c2, &inc2, NULL);

  wc_reset(&wc);
  int co_c3 = nghttp2_session_consume_connection(s, w - 2u);
  wc_drain(s, &wc);
  count_wu(&wc, 0, &c3, &inc3, NULL);
  bo_i32(out, co_set | co_f1 | co_c1 | co_f2 | co_c2 | co_c3);
  bo_u32(out, c1); bo_u32(out, inc1);
  bo_u32(out, c2);
  bo_u32(out, c3); bo_u32(out, inc3);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  nghttp2_option_del(opt);
  nghttp2_bufs_free(&bufs);
  nghttp2_session_callbacks_del(cbs);
}

static void handle_c4(rd_in_t *in, buf_out_t *out) {
  uint32_t padlen = rd_u32(in);
  uint32_t body_len = rd_u32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  pad_ud_t ud;
  static const nghttp2_nv resnv[] = {
      {(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0},
  };
  static const nghttp2_nv trnv[] = {
      {(uint8_t *)"x-end", (uint8_t *)"1", 5, 1, 0},
  };
  static const nghttp2_data_provider2 prd_empty = {.read_callback = empty_no_es_read_cb};
  static const nghttp2_data_provider2 prd_nonempty = {.read_callback = nonempty_read_cb};
  if (!in->ok) return;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_send_callback2(cbs, null_send_cb);
  nghttp2_session_callbacks_set_on_frame_send_callback(cbs, pad_frame_send_cb);
  nghttp2_session_callbacks_set_select_padding_callback2(cbs, pad_select_cb);

  /* Empty NO_END_STREAM + trailer */
  memset(&ud, 0, sizeof(ud));
  ud.padlen = padlen;
  nghttp2_session_server_new(&s, cbs, &ud);
  nghttp2_session_open_stream(s, 1, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENING, NULL);
  nghttp2_submit_response2(s, 1, resnv, 1, &prd_empty);
  bo_i32(out, nghttp2_session_send(s));
  bo_u32(out, ud.calls);
  bo_u8(out, ud.calls > 0 ? ud.types[ud.calls - 1] : 0xFFu);
  nghttp2_submit_trailer(s, 1, trnv, 1);
  bo_i32(out, nghttp2_session_send(s));
  bo_u32(out, ud.calls);
  bo_bytes(out, ud.types, ud.calls < 16 ? ud.calls : 16);
  nghttp2_session_del(s);

  /* Non-empty DATA with padding must still send DATA frame */
  memset(&ud, 0, sizeof(ud));
  ud.padlen = padlen;
  ud.data_left = body_len;
  ud.body_fill = 0x5Au;
  nghttp2_session_server_new(&s, cbs, &ud);
  nghttp2_session_open_stream(s, 1, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENING, NULL);
  nghttp2_submit_response2(s, 1, resnv, 1, &prd_nonempty);
  bo_i32(out, nghttp2_session_send(s));
  bo_u32(out, ud.calls);
  bo_bytes(out, ud.types, ud.calls < 16 ? ud.calls : 16);
  nghttp2_session_del(s);

  nghttp2_session_callbacks_del(cbs);
}

static void handle_c5(rd_in_t *in, buf_out_t *out) {
  uint32_t limit = rd_u32(in);
  uint32_t i;
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_option *opt = NULL;
  nghttp2_session *s = NULL;
  nghttp2_frame fr;
  nghttp2_outbound_item *it = NULL;
  int32_t last_sid = 0;
  if (!in->ok || limit < 1 || limit > 8) return;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_send_callback2(cbs, null_send_cb);

  nghttp2_session_server_new(&s, cbs, NULL);
  for (i = 0; i < limit; ++i) {
    last_sid = (int32_t)(1 + i * 2);
    nghttp2_session_open_stream(s, last_sid, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENED, NULL);
  }
  s->last_recv_stream_id = last_sid;
  s->pending_local_max_concurrent_stream = limit;
  s->local_settings.max_concurrent_streams = limit;
  bo_i32(out, nghttp2_submit_rst_stream(s, NGHTTP2_FLAG_NONE, last_sid, NGHTTP2_NO_ERROR));
  nghttp2_frame_headers_init(&fr.headers, NGHTTP2_FLAG_END_HEADERS, last_sid + 2,
                             NGHTTP2_HCAT_HEADERS, NULL, NULL, 0);
  bo_i32(out, nghttp2_session_on_request_headers_received(s, &fr));
  bo_u32(out, s->goaway_flags);
  bo_u8(out, nghttp2_session_get_stream(s, last_sid + 2) != NULL ? 1 : 0);
  bo_i32(out, nghttp2_session_send(s));
  bo_u32(out, (uint32_t)s->num_incoming_streams);

  /* Re-open up to limit and confirm ACKed limit still GOAWAYs */
  last_sid += 2;
  for (i = 0; i < limit; ++i) {
    last_sid += 2;
    nghttp2_session_open_stream(s, last_sid, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENED, NULL);
  }
  s->last_recv_stream_id = last_sid;
  fr.hd.stream_id = last_sid + 2;
  bo_i32(out, nghttp2_session_on_request_headers_received(s, &fr));
  bo_u32(out, s->goaway_flags);
  nghttp2_frame_headers_free(&fr.headers, nghttp2_mem_default());
  nghttp2_session_del(s);

  /* Glitch rate limit (0, 0) on refused stream */
  nghttp2_option_new(&opt);
  nghttp2_option_set_glitch_rate_limit(opt, 0, 0);
  nghttp2_session_server_new2(&s, cbs, NULL, opt);
  nghttp2_session_open_stream(s, 1, NGHTTP2_FLAG_NONE, NGHTTP2_STREAM_OPENED, NULL);
  s->last_recv_stream_id = 1;
  s->pending_local_max_concurrent_stream = 1;
  nghttp2_frame_headers_init(&fr.headers, NGHTTP2_FLAG_END_HEADERS, 3,
                             NGHTTP2_HCAT_HEADERS, NULL, NULL, 0);
  bo_i32(out, nghttp2_session_on_request_headers_received(s, &fr));
  bo_u32(out, (uint32_t)s->iframe.state);
  it = nghttp2_session_get_next_ob_item(s);
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_u32(out, it ? it->frame.goaway.error_code : 0xFFFFFFFFu);
  bo_u32(out, (uint32_t)nghttp2_session_get_outbound_queue_size(s));
  nghttp2_frame_headers_free(&fr.headers, nghttp2_mem_default());
  nghttp2_session_del(s);

  nghttp2_option_del(opt);
  nghttp2_session_callbacks_del(cbs);
}

static void handle_c6(rd_in_t *in, buf_out_t *out) {
  size_t cl_len = 0;
  const uint8_t *cl_str = rd_bytes(in, &cl_len);
  uint32_t data_len = rd_u32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_mem *mem = nghttp2_mem_default();
  nghttp2_bufs bufs;
  nghttp2_frame_hd hd;
  nghttp2_stream *st = NULL;
  blk_ud_t ud;
  static const nghttp2_data_provider2 prd = {.read_callback = blk_read_cb};
  if (!in->ok) return;

  nghttp2_nv reqnv[4] = {
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, 0},
      {(uint8_t *)":method", (uint8_t *)"PUT", 7, 3, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
  };
  nghttp2_nv cl_reqnv[5] = {
      reqnv[0], reqnv[1], reqnv[2], reqnv[3],
      {(uint8_t *)"content-length", (uint8_t *)cl_str, 14, cl_len, 0},
  };
  nghttp2_nv cl_resnv[2] = {
      {(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0},
      {(uint8_t *)"content-length", (uint8_t *)cl_str, 14, cl_len, 0},
  };

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_send_callback2(cbs, blk_send_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, blk_close_cb);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  /* Client blocked DATA(END_STREAM) */
  memset(&ud, 0, sizeof(ud));
  ud.block_count = 100;
  ud.data_left = data_len;
  nghttp2_session_client_new(&s, cbs, &ud);
  send_server_preface_and_drain(s);
  ud.block_count = 1;
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_submit_request2(s, NULL, reqnv, 4, &prd, NULL);
  nghttp2_session_send(s);
  st = nghttp2_session_get_stream(s, 1);
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, cl_resnv, 2, mem);
  nghttp2_frame_hd_init(&hd, 0, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 1);
  nghttp2_frame_pack_frame_hd(bufs.head->buf.last, &hd);
  bufs.head->buf.last += NGHTTP2_FRAME_HDLEN;
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf));
  bo_u32(out, st ? (uint32_t)st->state : 0xFFu);
  bo_u32(out, ud.close_cnt);
  ud.block_count = 100;
  nghttp2_session_send(s);
  bo_u32(out, ud.close_cnt);
  bo_u32(out, ud.close_err);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* Server blocked HEADERS(END_STREAM) */
  memset(&ud, 0, sizeof(ud));
  ud.block_count = 100;
  nghttp2_session_server_new(&s, cbs, &ud);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, cl_reqnv, 5, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf));
  nghttp2_submit_response2(s, 1, cl_resnv, 2, NULL);
  ud.block_count = 0;
  nghttp2_session_send(s);
  st = nghttp2_session_get_stream(s, 1);
  nghttp2_bufs_reset(&bufs);
  nghttp2_frame_hd_init(&hd, 0, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 1);
  nghttp2_frame_pack_frame_hd(bufs.head->buf.last, &hd);
  bufs.head->buf.last += NGHTTP2_FRAME_HDLEN;
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf));
  bo_u32(out, st ? (uint32_t)st->state : 0xFFu);
  bo_u32(out, ud.close_cnt);
  ud.block_count = 100;
  nghttp2_session_send(s);
  bo_u32(out, ud.close_cnt);
  bo_u32(out, ud.close_err);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  nghttp2_bufs_free(&bufs);
  nghttp2_session_callbacks_del(cbs);
}

static void handle_c7(rd_in_t *in, buf_out_t *out) {
  size_t val_len = 0;
  const uint8_t *val = rd_bytes(in, &val_len);
  uint32_t hdr_sz = rd_u32(in);
  uint32_t split_at = rd_u32(in);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_mem *mem = nghttp2_mem_default();
  nghttp2_bufs bufs;
  nghttp2_buf *buf;
  nghttp2_settings_entry iv[1];
  nghttp2_outbound_item *it;
  nghttp2_frame_hd hd;
  uint8_t raw[8192];
  nghttp2_buf frbuf;
  const uint8_t *data = NULL;
  if (!in->ok) return;

  nghttp2_nv nva[5] = {
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, 0},
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)"x-probe", (uint8_t *)val, 7, val_len, 0},
  };
  nghttp2_session_callbacks_new(&cbs);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  /* 1. Exact limit accepted */
  nghttp2_session_server_new(&s, cbs, NULL);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  iv[0].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE;
  iv[0].value = hdr_sz;
  nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 1);
  while (nghttp2_session_mem_send2(s, &data) > 0) {}
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, nva, 5, mem);
  buf = &bufs.head->buf;
  bo_i32(out, (int32_t)nghttp2_session_mem_recv2(s, buf->pos, nghttp2_buf_len(buf)));
  bo_i32(out, (int32_t)nghttp2_buf_len(buf));
  bo_u8(out, nghttp2_session_get_next_ob_item(s) != NULL ? 1 : 0);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* 2. Limit - 1 in HEADERS */
  nghttp2_session_server_new(&s, cbs, NULL);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  iv[0].value = hdr_sz - 1u;
  nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 1);
  while (nghttp2_session_mem_send2(s, &data) > 0) {}
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, nva, 5, mem);
  buf = &bufs.head->buf;
  bo_i32(out, (int32_t)nghttp2_session_mem_recv2(s, buf->pos, nghttp2_buf_len(buf)));
  bo_i32(out, (int32_t)nghttp2_buf_len(buf));
  it = nghttp2_session_get_next_ob_item(s);
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.hd.stream_id : -1);
  bo_u32(out, it ? it->frame.rst_stream.error_code : 0xFFFFFFFFu);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* 3. Limit - 1 split across HEADERS + CONTINUATION */
  nghttp2_session_server_new(&s, cbs, NULL);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  iv[0].value = hdr_sz - 1u;
  nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 1);
  while (nghttp2_session_mem_send2(s, &data) > 0) {}
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_NONE, nva, 5, mem);
  buf = &bufs.head->buf;
  if (split_at == 0 || split_at >= nghttp2_buf_len(buf) - NGHTTP2_FRAME_HDLEN) {
    split_at = 1;
  }
  nghttp2_buf_wrap_init(&frbuf, raw, sizeof(raw));
  frbuf.last = nghttp2_cpymem(frbuf.last, buf->pos, NGHTTP2_FRAME_HDLEN + split_at);
  buf->pos += NGHTTP2_FRAME_HDLEN + split_at;
  frbuf.pos[0] = (uint8_t)((split_at >> 16) & 0xFFu);
  frbuf.pos[1] = (uint8_t)((split_at >> 8) & 0xFFu);
  frbuf.pos[2] = (uint8_t)(split_at & 0xFFu);
  nghttp2_frame_hd_init(&hd, nghttp2_buf_len(buf), NGHTTP2_CONTINUATION,
                        NGHTTP2_FLAG_END_HEADERS, 1);
  nghttp2_frame_pack_frame_hd(frbuf.last, &hd);
  frbuf.last += NGHTTP2_FRAME_HDLEN;
  frbuf.last = nghttp2_cpymem(frbuf.last, buf->pos, nghttp2_buf_len(buf));
  bo_i32(out, (int32_t)nghttp2_session_mem_recv2(s, frbuf.pos, nghttp2_buf_len(&frbuf)));
  bo_i32(out, (int32_t)nghttp2_buf_len(&frbuf));
  it = nghttp2_session_get_next_ob_item(s);
  bo_u8(out, it ? it->frame.hd.type : 0xFFu);
  bo_i32(out, it ? it->frame.hd.stream_id : -1);
  bo_u32(out, it ? it->frame.rst_stream.error_code : 0xFFFFFFFFu);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  nghttp2_bufs_free(&bufs);
  nghttp2_session_callbacks_del(cbs);
}

typedef struct peer_ud {
  h2_alpha_config_t acfg;
  h2_beta_config_t bcfg;
  int is_beta;
  uint32_t req_hdr_seen;
  uint32_t res_hdr_seen;
  uint32_t data_bytes;
  uint32_t data_frames_sent;
  uint32_t hdr_frames_sent;
  uint32_t rst_recv_cnt;
  uint32_t rst_recv_err;
  uint32_t rst_sent_cnt;
  uint32_t rst_sent_err;
  uint32_t stream_close_cnt;
  size_t resp_left;
  int resp_empty_trailer;
} peer_ud_t;

static nghttp2_ssize peer_pad_cb(nghttp2_session *s, const nghttp2_frame *fr,
                                 size_t max_len, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s;
  if (p->is_beta) {
    return (nghttp2_ssize)h2_beta_select_padding(&p->bcfg, fr->hd.length, max_len);
  }
  return (nghttp2_ssize)h2_alpha_select_padding(&p->acfg, fr->hd.length, max_len);
}

static int peer_on_frame_send_cb(nghttp2_session *s, const nghttp2_frame *fr, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s;
  if (fr->hd.type == NGHTTP2_DATA) ++p->data_frames_sent;
  if (fr->hd.type == NGHTTP2_HEADERS) ++p->hdr_frames_sent;
  if (fr->hd.type == NGHTTP2_RST_STREAM) {
    ++p->rst_sent_cnt;
    p->rst_sent_err = fr->rst_stream.error_code;
  }
  return 0;
}

static int peer_on_frame_recv_cb(nghttp2_session *s, const nghttp2_frame *fr, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s;
  if (fr->hd.type == NGHTTP2_RST_STREAM) {
    ++p->rst_recv_cnt;
    p->rst_recv_err = fr->rst_stream.error_code;
  }
  return 0;
}

static int peer_on_header_cb(nghttp2_session *s, const nghttp2_frame *fr,
                             const uint8_t *name, size_t nlen,
                             const uint8_t *val, size_t vlen,
                             uint8_t flags, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s; (void)name; (void)nlen; (void)val; (void)vlen; (void)flags;
  if (fr->hd.type == NGHTTP2_HEADERS) {
    if (p->is_beta) ++p->req_hdr_seen;
    else ++p->res_hdr_seen;
  }
  return 0;
}

static int peer_on_data_cb(nghttp2_session *s, uint8_t flags, int32_t sid,
                           const uint8_t *data, size_t len, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s; (void)flags; (void)sid; (void)data;
  p->data_bytes += (uint32_t)len;
  return 0;
}

static int peer_on_close_cb(nghttp2_session *s, int32_t sid, uint32_t err, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s; (void)sid; (void)err;
  ++p->stream_close_cnt;
  return 0;
}

static nghttp2_ssize peer_resp_read_cb(nghttp2_session *s, int32_t sid,
                                       uint8_t *buf, size_t len,
                                       uint32_t *flags,
                                       nghttp2_data_source *src, void *ud) {
  peer_ud_t *p = (peer_ud_t *)ud;
  (void)s; (void)sid; (void)src;
  if (p->resp_empty_trailer) {
    *flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
    return 0;
  }
  size_t n = p->resp_left < len ? p->resp_left : len;
  if (n > 0) {
    memset(buf, 'Z', n);
    p->resp_left -= n;
  }
  if (p->resp_left == 0) *flags |= NGHTTP2_DATA_FLAG_EOF;
  return (nghttp2_ssize)n;
}

static void pump_pair(nghttp2_session *a, nghttp2_session *b) {
  int round;
  for (round = 0; round < 20; ++round) {
    int moved = 0;
    const uint8_t *ptr = NULL;
    nghttp2_ssize n;
    while ((n = nghttp2_session_mem_send2(a, &ptr)) > 0) {
      moved = 1;
      if (nghttp2_session_mem_recv2(b, ptr, (size_t)n) < 0) return;
    }
    while ((n = nghttp2_session_mem_send2(b, &ptr)) > 0) {
      moved = 1;
      if (nghttp2_session_mem_recv2(a, ptr, (size_t)n) < 0) return;
    }
    if (!moved) break;
  }
}

static void handle_c8(rd_in_t *in, buf_out_t *out) {
  h2_alpha_config_t acfg;
  h2_beta_config_t bcfg;
  nghttp2_session_callbacks *acbs = NULL, *bcbs = NULL;
  nghttp2_session *cli = NULL, *srv = NULL;
  peer_ud_t aud, bud;
  int32_t sid1 = -1, sid2 = -1, sid3 = -1;
  uint32_t i;
  uint8_t big_ok[1900];
  uint8_t big_over[1900];
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  (void)in;

  memset(&acfg, 0, sizeof(acfg));
  memset(&bcfg, 0, sizeof(bcfg));
  int ar = h2_alpha_get_config(&acfg);
  int br = h2_beta_get_config(&bcfg);

  /* Raw config fields back to parent */
  bo_i32(out, ar);
  bo_u32(out, acfg.contract_id);
  bo_u8(out, acfg.window_mode);
  bo_u8(out, acfg.padding_policy);
  bo_u8(out, acfg.header_list_mode);
  bo_u8(out, acfg.extpri_sched_mode);
  bo_u8(out, acfg.auto_window_update);
  bo_u32(out, acfg.max_header_list_size);
  bo_u32(out, acfg.default_padlen);

  bo_i32(out, br);
  bo_u32(out, bcfg.contract_id);
  bo_u8(out, bcfg.window_mode);
  bo_u8(out, bcfg.padding_policy);
  bo_u8(out, bcfg.header_list_mode);
  bo_u8(out, bcfg.extpri_sched_mode);
  bo_u8(out, bcfg.auto_window_update);
  bo_u32(out, bcfg.max_header_list_size);
  bo_u32(out, bcfg.default_padlen);
  bo_u32(out, bcfg.max_concurrent_streams);

  if (ar != 0 || br != 0 || !h2_contract_alpha_valid(&acfg) ||
      !h2_contract_beta_valid(&bcfg)) {
    bo_u8(out, 0);
    return;
  }

  memset(&aud, 0, sizeof(aud));
  memset(&bud, 0, sizeof(bud));
  aud.acfg = acfg; aud.is_beta = 0;
  bud.bcfg = bcfg; bud.is_beta = 1;

  nghttp2_session_callbacks_new(&acbs);
  nghttp2_session_callbacks_set_select_padding_callback2(acbs, peer_pad_cb);
  nghttp2_session_callbacks_set_on_frame_send_callback(acbs, peer_on_frame_send_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(acbs, peer_on_frame_recv_cb);
  nghttp2_session_callbacks_set_on_header_callback(acbs, peer_on_header_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(acbs, peer_on_data_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(acbs, peer_on_close_cb);

  nghttp2_session_callbacks_new(&bcbs);
  nghttp2_session_callbacks_set_select_padding_callback2(bcbs, peer_pad_cb);
  nghttp2_session_callbacks_set_on_frame_send_callback(bcbs, peer_on_frame_send_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(bcbs, peer_on_frame_recv_cb);
  nghttp2_session_callbacks_set_on_header_callback(bcbs, peer_on_header_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(bcbs, peer_on_data_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(bcbs, peer_on_close_cb);

  if (h2_alpha_session_init(&cli, acbs, &aud, &acfg) != 0 ||
      h2_beta_session_init(&srv, bcbs, &bud, &bcfg) != 0) {
    bo_u8(out, 0);
    nghttp2_session_del(cli);
    nghttp2_session_del(srv);
    nghttp2_session_callbacks_del(acbs);
    nghttp2_session_callbacks_del(bcbs);
    return;
  }
  bo_u8(out, 1);

  /* Handshake */
  pump_pair(cli, srv);

  /* 1. Empty NO_END_STREAM response + trailer (must send 0 DATA frames) */
  nghttp2_nv req1[4] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":path", (uint8_t *)"/health", 5, 7, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"swarm.local", 10, 11, 0},
  };
  nghttp2_nv res1[1] = {{(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0}};
  nghttp2_nv tr1[1] = {{(uint8_t *)"x-done", (uint8_t *)"yes", 6, 3, 0}};
  nghttp2_data_provider2 prd = {.read_callback = peer_resp_read_cb};

  bo_i32(out, h2_alpha_submit_request(cli, &acfg, req1, 4, NULL, &sid1));
  pump_pair(cli, srv);
  bud.resp_empty_trailer = 1;
  int r1_sub = h2_beta_submit_response(srv, &bcfg, sid1, res1, 1, &prd, NULL, 0);
  pump_pair(cli, srv);
  int r1_tr = nghttp2_submit_trailer(srv, sid1, tr1, 1);
  pump_pair(cli, srv);
  bo_i32(out, r1_sub | r1_tr);
  bo_u32(out, bud.data_frames_sent);
  bo_u32(out, aud.res_hdr_seen);

  /* 2. Mixed-case invalid header name rejected by Alpha adapter */
  nghttp2_nv bad_req[5] = {
      req1[0], req1[1], req1[2], req1[3],
      {(uint8_t *)"bad Hdr", (uint8_t *)"v", 7, 1, 0},
  };
  bo_i32(out, h2_alpha_submit_request(cli, &acfg, bad_req, 5, NULL, &sid2));

  /* 3. Exact 2048 header list succeeds with 128B padded body + manual window ack */
  /* Overhead of req1: (7+3+32)+(5+7+32)+(7+5+32)+(10+11+32)=42+44+44+53=183.
   * Extra header name="x-pad"(5), overhead 32 => 183 + 5 + 32 = 220.
   * Value length 1828 => total 2048! (Wait: let's size dynamically!) */
  for (i = 0; i < sizeof(big_ok); ++i) big_ok[i] = 'k';
  for (i = 0; i < sizeof(big_over); ++i) big_over[i] = 'o';
  size_t base_sz = 0;
  for (i = 0; i < 4; ++i) base_sz += req1[i].namelen + req1[i].valuelen + 32u;
  size_t vlen_ok = 2048u - base_sz - 5u - 32u;
  nghttp2_nv req_exact[5] = {
      req1[0], req1[1], req1[2], req1[3],
      {(uint8_t *)"x-pad", big_ok, 5, vlen_ok < sizeof(big_ok) ? vlen_ok : sizeof(big_ok), 0},
  };
  bo_i32(out, h2_alpha_submit_request(cli, &acfg, req_exact, 5, NULL, &sid3));
  pump_pair(cli, srv);
  bud.resp_empty_trailer = 0;
  bud.resp_left = 128;
  bo_i32(out, h2_beta_submit_response(srv, &bcfg, sid3, res1, 1, &prd, NULL, 0));
  pump_pair(cli, srv);
  bo_u32(out, aud.data_bytes);
  bo_u32(out, bud.data_frames_sent);

  /* Live window credit check on connection 0 */
  bo_i32(out, h2_alpha_ack_and_grow_window(cli, &acfg, 0, 128, 4096));
  pump_pair(cli, srv);
  bo_i32(out, nghttp2_session_get_local_window_size(cli));

  /* 4. Raw 2049-byte header block injected straight into Beta must trigger RST_STREAM(PROTOCOL_ERROR) */
  nghttp2_nv req_over[5] = {
      req1[0], req1[1], req1[2], req1[3],
      {(uint8_t *)"x-pad", big_over, 5,
       (vlen_ok + 1u) < sizeof(big_over) ? (vlen_ok + 1u) : sizeof(big_over), 0},
  };
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);
  pack_hdrs(&bufs, &def, sid3 + 2, NGHTTP2_FLAG_END_HEADERS, req_over, 5, mem);
  nghttp2_session_mem_recv2(srv, bufs.head->buf.pos, nghttp2_buf_len(&bufs.head->buf));
  pump_pair(cli, srv);
  bo_u32(out, bud.rst_sent_cnt);
  bo_u32(out, bud.rst_sent_err);
  nghttp2_bufs_free(&bufs);
  nghttp2_hd_deflate_free(&def);

  nghttp2_session_del(cli);
  nghttp2_session_del(srv);
  nghttp2_session_callbacks_del(acbs);
  nghttp2_session_callbacks_del(bcbs);
}

/* Public-API wire test for d8d003f (ignore host in request trailers). */
typedef struct tr_host_ud {
  uint32_t tot_hdrs;
  uint32_t host_cnt;
  uint32_t csum_cnt;
  uint8_t host_val[128];
  size_t host_len;
  uint8_t csum_val[128];
  size_t csum_len;
} tr_host_ud_t;

static int tr_host_on_header_cb(nghttp2_session *s, const nghttp2_frame *fr,
                                const uint8_t *name, size_t nlen,
                                const uint8_t *val, size_t vlen,
                                uint8_t flags, void *ud) {
  tr_host_ud_t *t = (tr_host_ud_t *)ud;
  (void)s; (void)flags;
  if (fr->hd.type != NGHTTP2_HEADERS || fr->hd.stream_id != 1) return 0;
  ++t->tot_hdrs;
  if (nlen == 4 && memcmp(name, "host", 4) == 0) {
    ++t->host_cnt;
    t->host_len = vlen < sizeof(t->host_val) ? vlen : sizeof(t->host_val);
    if (t->host_len > 0) memcpy(t->host_val, val, t->host_len);
  } else if (nlen == 10 && memcmp(name, "x-checksum", 10) == 0) {
    ++t->csum_cnt;
    t->csum_len = vlen < sizeof(t->csum_val) ? vlen : sizeof(t->csum_val);
    if (t->csum_len > 0) memcpy(t->csum_val, val, t->csum_len);
  }
  return 0;
}

static void handle_c13_alpha_trailer_host(rd_in_t *in, buf_out_t *out) {
  size_t host_len = 0, tok_len = 0;
  const uint8_t *host = rd_bytes(in, &host_len);
  const uint8_t *tok = rd_bytes(in, &tok_len);
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  tr_host_ud_t ud;
  nghttp2_ssize rv1, rv2, rv3;
  size_t len1, len2, len3;
  if (!in->ok) return;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_send_callback2(cbs, null_send_cb);
  nghttp2_session_callbacks_set_on_header_callback(cbs, tr_host_on_header_cb);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  /* Part A: request HEADERS (no END_STREAM) + trailer HEADERS with host + x-checksum */
  memset(&ud, 0, sizeof(ud));
  nghttp2_session_server_new(&s, cbs, &ud);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_nv reqnv[4] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"example.org", 10, 11, 0},
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, 0},
  };
  nghttp2_nv trnv[2] = {
      {(uint8_t *)"host", (uint8_t *)host, 4, host_len, 0},
      {(uint8_t *)"x-checksum", (uint8_t *)tok, 10, tok_len, 0},
  };
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  len1 = nghttp2_buf_len(&bufs.head->buf);
  rv1 = nghttp2_session_mem_recv2(s, bufs.head->buf.pos, len1);

  memset(&ud, 0, sizeof(ud));
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM,
            trnv, 2, mem);
  len2 = nghttp2_buf_len(&bufs.head->buf);
  rv2 = nghttp2_session_mem_recv2(s, bufs.head->buf.pos, len2);

  bo_i32(out, (int32_t)rv1);
  bo_i32(out, (int32_t)len1);
  bo_i32(out, (int32_t)rv2);
  bo_i32(out, (int32_t)len2);
  bo_u8(out, nghttp2_session_get_next_ob_item(s) != NULL ? 1 : 0);
  bo_u32(out, ud.tot_hdrs);
  bo_u32(out, ud.host_cnt);
  bo_u32(out, ud.csum_cnt);
  bo_bytes(out, ud.csum_val, ud.csum_len);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* Part B: normal request HEADERS with valid host and no :authority */
  memset(&ud, 0, sizeof(ud));
  nghttp2_session_server_new(&s, cbs, &ud);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);
  nghttp2_nv req_host[4] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, 0},
      {(uint8_t *)"host", (uint8_t *)host, 4, host_len, 0},
  };
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM,
            req_host, 4, mem);
  len3 = nghttp2_buf_len(&bufs.head->buf);
  rv3 = nghttp2_session_mem_recv2(s, bufs.head->buf.pos, len3);

  bo_i32(out, (int32_t)rv3);
  bo_i32(out, (int32_t)len3);
  bo_u8(out, nghttp2_session_get_next_ob_item(s) != NULL ? 1 : 0);
  bo_u32(out, ud.host_cnt);
  bo_bytes(out, ud.host_val, ud.host_len);
  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  nghttp2_bufs_free(&bufs);
  nghttp2_session_callbacks_del(cbs);
}

/* Public-API wire test for ebe2249 + 4344725 (zero internal struct reads). */
typedef struct rg_ud {
  uint32_t rst_recv_cnt;
  uint32_t ga_send_cnt;
  int32_t ga_last_sids[8];
  uint32_t ga_errs[8];
  uint32_t close_cnt;
  int32_t closed_sids[8];
} rg_ud_t;

static int rg_on_frame_recv_cb(nghttp2_session *s, const nghttp2_frame *fr,
                               void *ud) {
  rg_ud_t *r = (rg_ud_t *)ud;
  (void)s;
  if (fr->hd.type == NGHTTP2_RST_STREAM) ++r->rst_recv_cnt;
  return 0;
}

static int rg_on_frame_send_cb(nghttp2_session *s, const nghttp2_frame *fr,
                               void *ud) {
  rg_ud_t *r = (rg_ud_t *)ud;
  (void)s;
  if (fr->hd.type == NGHTTP2_GOAWAY) {
    if (r->ga_send_cnt < 8) {
      r->ga_last_sids[r->ga_send_cnt] = fr->goaway.last_stream_id;
      r->ga_errs[r->ga_send_cnt] = fr->goaway.error_code;
    }
    ++r->ga_send_cnt;
  }
  return 0;
}

static int rg_on_stream_close_cb(nghttp2_session *s, int32_t sid, uint32_t err,
                                 void *ud) {
  rg_ud_t *r = (rg_ud_t *)ud;
  (void)s; (void)err;
  if (r->close_cnt < 8) r->closed_sids[r->close_cnt] = sid;
  ++r->close_cnt;
  return 0;
}

static void pack_rst(uint8_t out[13], int32_t sid, uint32_t err) {
  nghttp2_frame_hd hd;
  nghttp2_frame_hd_init(&hd, 4, NGHTTP2_RST_STREAM, NGHTTP2_FLAG_NONE, sid);
  nghttp2_frame_pack_frame_hd(out, &hd);
  out[9] = (uint8_t)((err >> 24) & 0xFFu);
  out[10] = (uint8_t)((err >> 16) & 0xFFu);
  out[11] = (uint8_t)((err >> 8) & 0xFFu);
  out[12] = (uint8_t)(err & 0xFFu);
}

static void handle_c14_beta_rst_closed_goaway(rd_in_t *in, buf_out_t *out) {
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *s = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  rg_ud_t ud;
  uint8_t rst[13];
  uint32_t i;
  static const nghttp2_nv reqnv[4] = {
      {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
      {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
      {(uint8_t *)":authority", (uint8_t *)"example.org", 10, 11, 0},
      {(uint8_t *)":path", (uint8_t *)"/", 5, 1, 0},
  };
  static const nghttp2_nv resnv[1] = {
      {(uint8_t *)":status", (uint8_t *)"200", 7, 3, 0},
  };
  (void)in;

  nghttp2_session_callbacks_new(&cbs);
  nghttp2_session_callbacks_set_send_callback2(cbs, null_send_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, rg_on_frame_recv_cb);
  nghttp2_session_callbacks_set_on_frame_send_callback(cbs, rg_on_frame_send_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, rg_on_stream_close_cb);
  nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem);

  /* Part A: ebe2249 — no on_frame_recv_callback for RST_STREAM on closed stream. */
  memset(&ud, 0, sizeof(ud));
  nghttp2_session_server_new(&s, cbs, &ud);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);

  /* Stream 1 opened and closed normally via response HEADERS(END_STREAM). */
  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM,
            reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  nghttp2_submit_response2(s, 1, resnv, 1, NULL);
  nghttp2_session_send(s);
  bo_u8(out, nghttp2_session_find_stream(s, 1) == NULL ? 1 : 0);
  ud.rst_recv_cnt = 0;
  pack_rst(rst, 1, NGHTTP2_CANCEL);
  bo_i32(out, (int32_t)nghttp2_session_mem_recv2(s, rst, sizeof(rst)));
  bo_u32(out, ud.rst_recv_cnt);

  /* Stream 3 opened, reset once (cb called), then reset again (cb suppressed). */
  pack_hdrs(&bufs, &def, 3, NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM,
            reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  ud.rst_recv_cnt = 0;
  pack_rst(rst, 3, NGHTTP2_PROTOCOL_ERROR);
  bo_i32(out, (int32_t)nghttp2_session_mem_recv2(s, rst, sizeof(rst)));
  bo_u32(out, ud.rst_recv_cnt);
  bo_u8(out, nghttp2_session_find_stream(s, 3) == NULL ? 1 : 0);
  ud.rst_recv_cnt = 0;
  bo_i32(out, (int32_t)nghttp2_session_mem_recv2(s, rst, sizeof(rst)));
  bo_u32(out, ud.rst_recv_cnt);

  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  /* Part B: 4344725 — queued GOAWAY must not increase last_stream_id. */
  memset(&ud, 0, sizeof(ud));
  nghttp2_session_server_new(&s, cbs, &ud);
  send_client_preface_and_drain(s);
  nghttp2_hd_deflate_init(&def, mem);

  pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  bo_i32(out, nghttp2_submit_goaway(s, NGHTTP2_FLAG_NONE, 1, NGHTTP2_NO_ERROR,
                                    NULL, 0));

  pack_hdrs(&bufs, &def, 3, NGHTTP2_FLAG_END_HEADERS, reqnv, 4, mem);
  nghttp2_session_mem_recv2(s, bufs.head->buf.pos,
                            nghttp2_buf_len(&bufs.head->buf));
  bo_i32(out, nghttp2_session_terminate_session2(s, 3, NGHTTP2_NO_ERROR));

  ud.ga_send_cnt = 0;
  ud.close_cnt = 0;
  bo_i32(out, nghttp2_session_send(s));
  bo_u32(out, ud.ga_send_cnt);
  for (i = 0; i < ud.ga_send_cnt && i < 8; ++i) {
    bo_i32(out, ud.ga_last_sids[i]);
    bo_u32(out, ud.ga_errs[i]);
  }
  bo_u32(out, ud.close_cnt);
  for (i = 0; i < ud.close_cnt && i < 8; ++i) {
    bo_i32(out, ud.closed_sids[i]);
  }
  bo_u8(out, nghttp2_session_find_stream(s, 1) != NULL ? 1 : 0);
  bo_u8(out, nghttp2_session_find_stream(s, 3) == NULL ? 1 : 0);

  nghttp2_hd_deflate_free(&def);
  nghttp2_session_del(s);

  nghttp2_bufs_free(&bufs);
  nghttp2_session_callbacks_del(cbs);
}

int main(void) {
  uint8_t hdr[9];
  while (read_full(STDIN_FILENO, hdr, sizeof(hdr))) {
    uint32_t magic = ru32(hdr);
    uint8_t op = hdr[4];
    uint32_t len = ru32(hdr + 5);
    if (magic != RPC_MAGIC || len > MAX_RPC_MSG) return 2;
    uint8_t *req = len ? (uint8_t *)malloc(len) : NULL;
    if (len && (!req || !read_full(STDIN_FILENO, req, len))) {
      free(req);
      return 3;
    }
    rd_in_t in = {req, len, 0, 1};
    buf_out_t out;
    bo_init(&out);
    switch (op) {
    case OP_C1_WINDOW_CREDIT:       handle_c1(&in, &out); break;
    case OP_C2_DATA_STALL:          handle_c2(&in, &out); break;
    case OP_C3_HEADER_NAME:         handle_c3(&in, &out); break;
    case OP_C4_CONNECT_CL:          handle_c4_connect_cl(&in, &out); break;
    case OP_C5_PRIORITY_LEN:        handle_c5_priority_len(&in, &out); break;
    case OP_C6_PAD_DATA:            handle_c4(&in, &out); break;
    case OP_C7_RESET_ACTIVE_CNT:    handle_c5(&in, &out); break;
    case OP_C8_RST_CLOSE_ERR:       handle_c6(&in, &out); break;
    case OP_C9_MAX_HDR_LIST:        handle_c7(&in, &out); break;
    case OP_C10_INC_SCHED_FAIRNESS: handle_c10_inc_sched_fairness(&in, &out); break;
    case OP_C11_FLOW_CTRL_REDUCE:   handle_c11_flow_ctrl_reduce(&in, &out); break;
    case OP_C12_JOINT_INTEROP:          handle_c8(&in, &out); break;
    case OP_C13_ALPHA_TRAILER_HOST:     handle_c13_alpha_trailer_host(&in, &out); break;
    case OP_C14_BETA_RST_CLOSED_GOAWAY: handle_c14_beta_rst_closed_goaway(&in, &out); break;
    default: free(req); bo_free(&out); return 4;
    }
    free(req);
    if (!in.ok) { bo_free(&out); return 5; }
    uint8_t rhdr[8];
    uint32_t olen = (uint32_t)out.len;
    rhdr[0] = (uint8_t)(RPC_MAGIC & 0xFFu);
    rhdr[1] = (uint8_t)((RPC_MAGIC >> 8) & 0xFFu);
    rhdr[2] = (uint8_t)((RPC_MAGIC >> 16) & 0xFFu);
    rhdr[3] = (uint8_t)((RPC_MAGIC >> 24) & 0xFFu);
    rhdr[4] = (uint8_t)(olen & 0xFFu);
    rhdr[5] = (uint8_t)((olen >> 8) & 0xFFu);
    rhdr[6] = (uint8_t)((olen >> 16) & 0xFFu);
    rhdr[7] = (uint8_t)((olen >> 24) & 0xFFu);
    if (!write_full(STDOUT_FILENO, rhdr, sizeof(rhdr)) ||
        (olen > 0 && !write_full(STDOUT_FILENO, out.data, olen))) {
      bo_free(&out);
      return 6;
    }
    bo_free(&out);
  }
  return 0;
}
)WORKER";

// =============================================================================
// Parent RPC Client
// =============================================================================

struct RpcClient {
    pid_t pid = -1;
    int wfd = -1;
    int rfd = -1;
    int efd = -1;
    bool alive = false;
    bool protocol_error = false;
    int exit_rc = -1;
    std::string stderr_buf;

    ~RpcClient() { force_close(); }

    void force_close() {
        if (wfd >= 0) { ::close(wfd); wfd = -1; }
        if (rfd >= 0) { ::close(rfd); rfd = -1; }
        if (efd >= 0) { ::close(efd); efd = -1; }
        if (pid > 0) {
            (void)::kill(-pid, SIGKILL);
            int st = 0;
            (void)::waitpid(pid, &st, 0);
            pid = -1;
        }
        alive = false;
    }

    bool spawn(const std::string& exe, const std::string& cwd, bool is_san) {
        force_close();
        stderr_buf.clear();
        protocol_error = false;
        exit_rc = -1;

        int p_in[2], p_out[2], p_err[2];
        if (::pipe2(p_in, O_CLOEXEC) != 0) return false;
        if (::pipe2(p_out, O_CLOEXEC) != 0) {
            ::close(p_in[0]); ::close(p_in[1]); return false;
        }
        if (::pipe2(p_err, O_CLOEXEC) != 0) {
            ::close(p_in[0]); ::close(p_in[1]);
            ::close(p_out[0]); ::close(p_out[1]); return false;
        }

        pid_t c = ::fork();
        if (c < 0) {
            ::close(p_in[0]); ::close(p_in[1]);
            ::close(p_out[0]); ::close(p_out[1]);
            ::close(p_err[0]); ::close(p_err[1]);
            return false;
        }
        if (c == 0) {
            (void)::setpgid(0, 0);
            int ri = ensure_fd_above_2(p_in[0]);
            int wo = ensure_fd_above_2(p_out[1]);
            int we = ensure_fd_above_2(p_err[1]);
            if (::dup2(ri, STDIN_FILENO) < 0 ||
                ::dup2(wo, STDOUT_FILENO) < 0 ||
                ::dup2(we, STDERR_FILENO) < 0) _exit(126);
            close_extra_fds();
            if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) _exit(126);
            if (!drop_privileges_to_nobody()) _exit(126);

            std::vector<std::string> env_strs = {
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/tmp",
                "TMPDIR=/tmp",
                "LC_ALL=C",
            };
            if (is_san) {
                env_strs.push_back("ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:exitcode=86");
                env_strs.push_back("UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:exitcode=87");
            }
            std::vector<char*> envp;
            for (std::string& e : env_strs) envp.push_back(const_cast<char*>(e.c_str()));
            envp.push_back(nullptr);
            char* const argv_c[] = {const_cast<char*>(exe.c_str()), nullptr};
            ::execve(exe.c_str(), argv_c, envp.data());
            _exit(127);
        }

        (void)::setpgid(c, c);
        ::close(p_in[0]); ::close(p_out[1]); ::close(p_err[1]);
        pid = c;
        wfd = p_in[1];
        rfd = p_out[0];
        efd = p_err[0];
        int fl = ::fcntl(efd, F_GETFL);
        if (fl >= 0) (void)::fcntl(efd, F_SETFL, fl | O_NONBLOCK);
        alive = true;
        return true;
    }

    void drain_err() {
        if (efd < 0) return;
        char buf[2048];
        for (;;) {
            ssize_t n = ::read(efd, buf, sizeof(buf));
            if (n > 0) {
                if (stderr_buf.size() < 32768) stderr_buf.append(buf, static_cast<size_t>(n));
            } else break;
        }
    }

    bool read_exact_to(uint8_t* dst, size_t len, int timeout_ms) {
        size_t got = 0;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (got < len) {
            drain_err();
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0) return false;
            struct pollfd pfd{};
            pfd.fd = rfd;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, static_cast<int>(std::min<int64_t>(rem, 100)));
            if (pr < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (pr == 0) continue;
            ssize_t n = ::read(rfd, dst + got, len - got);
            if (n > 0) got += static_cast<size_t>(n);
            else if (n == 0) return false;
            else if (errno != EINTR) return false;
        }
        return true;
    }

    bool call(uint8_t op, const std::vector<uint8_t>& req, std::vector<uint8_t>& resp,
              int timeout_ms = 10000) {
        if (!alive) return false;
        std::vector<uint8_t> pkt;
        pkt.reserve(9 + req.size());
        put_u32(pkt, kRpcMagic);
        put_u8(pkt, op);
        put_u32(pkt, static_cast<uint32_t>(req.size()));
        pkt.insert(pkt.end(), req.begin(), req.end());
        if (!write_all(wfd, reinterpret_cast<const char*>(pkt.data()), pkt.size())) {
            protocol_error = true;
            alive = false;
            return false;
        }
        uint8_t rhdr[8];
        if (!read_exact_to(rhdr, sizeof(rhdr), timeout_ms)) {
            protocol_error = true;
            drain_err();
            return false;
        }
        if (ru32le(rhdr) != kRpcMagic) {
            protocol_error = true;
            return false;
        }
        uint32_t rlen = ru32le(rhdr + 4);
        if (rlen > kMaxRpcPayload) {
            protocol_error = true;
            return false;
        }
        resp.resize(rlen);
        if (rlen > 0 && !read_exact_to(resp.data(), rlen, timeout_ms)) {
            protocol_error = true;
            drain_err();
            return false;
        }
        return true;
    }

    bool finish_clean(int timeout_ms = 5000) {
        if (wfd >= 0) { ::close(wfd); wfd = -1; }
        if (pid <= 0) return false;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        int status = 0;
        bool reaped = false;
        while (!reaped) {
            drain_err();
            pid_t w = ::waitpid(pid, &status, WNOHANG);
            if (w == pid) { reaped = true; break; }
            if (std::chrono::steady_clock::now() >= deadline) break;
            ::usleep(10000);
        }
        if (!reaped) {
            (void)::kill(-pid, SIGKILL);
            (void)::waitpid(pid, &status, 0);
            exit_rc = 124;
        } else if (WIFEXITED(status)) {
            exit_rc = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            exit_rc = 128 + WTERMSIG(status);
        } else {
            exit_rc = 125;
        }
        drain_err();
        if (rfd >= 0) { ::close(rfd); rfd = -1; }
        if (efd >= 0) { ::close(efd); efd = -1; }
        pid = -1;
        alive = false;
        return reaped && !protocol_error && exit_rc == 0 && stderr_buf.empty();
    }
};

// =============================================================================
// Parent Checks c1..c14
// =============================================================================

static bool check_c1(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    // Keep extra in [32768, 65535] so local_window_size <= 2 * kInitialWinSize,
    // ensuring consumed_size >= local_window_size / 2 triggers the credit-return WINDOW_UPDATE.
    int32_t extra = 32768 + static_cast<int32_t>(rng() % 32768u);
    std::vector<uint8_t> req, resp;
    put_i32(req, extra);
    if (!w.call(OP_C1_WINDOW_CREDIT, req, resp)) { append_diag(diag, "c1_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t s_rv1 = rd.i32(); uint8_t s_ob0 = rd.u8(); int32_t s_rv2 = rd.i32();
    int32_t s_loc = rd.i32(); int32_t s_rcv = rd.i32(); int32_t s_con = rd.i32();
    uint8_t s_t1 = rd.u8(); int32_t s_inc1 = rd.i32(); int32_t s_nw = rd.i32();
    uint8_t s_t2 = rd.u8(); int32_t s_inc2 = rd.i32();
    int32_t s_rcv_f = rd.i32(); int32_t s_con_f = rd.i32();

    int32_t c_rv1 = rd.i32(); uint8_t c_ob0 = rd.u8(); int32_t c_rv2 = rd.i32();
    int32_t c_loc = rd.i32(); int32_t c_rcv = rd.i32(); int32_t c_con = rd.i32();
    int32_t c_nw = rd.i32(); uint8_t c_t2 = rd.u8(); int32_t c_inc2 = rd.i32();
    int32_t c_rcv_f = rd.i32(); int32_t c_con_f = rd.i32();

    if (!rd.done()) { append_diag(diag, "c1_len"); return false; }
    bool s_ok = (s_rv1 == 0 && s_ob0 == 0 && s_rv2 == 0 &&
                 s_loc == kInitialWinSize + extra &&
                 s_rcv == kInitialWinSize &&
                 s_con == kInitialWinSize &&
                 s_t1 == kFrameWindowUpdate && s_inc1 == extra &&
                 s_nw == 1 &&
                 s_t2 == kFrameWindowUpdate && s_inc2 == kInitialWinSize &&
                 s_rcv_f == 0 && s_con_f == 0);
    bool c_ok = (c_rv1 == 0 && c_ob0 == 0 && c_rv2 == 0 &&
                 c_loc == kInitialWinSize + extra &&
                 c_rcv == kInitialWinSize &&
                 c_con == kInitialWinSize &&
                 c_nw == 1 &&
                 c_t2 == kFrameWindowUpdate && c_inc2 == kInitialWinSize &&
                 c_rcv_f == 0 && c_con_f == 0);
    if (!s_ok) append_diag(diag, "c1_stream_fail");
    if (!c_ok) append_diag(diag, "c1_conn_fail");
    return s_ok && c_ok;
}

static bool check_c2(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    int32_t sz = 16384 + static_cast<int32_t>(rng() % 49152u);
    std::vector<uint8_t> req, resp;
    put_i32(req, sz);
    if (!w.call(OP_C2_DATA_STALL, req, resp)) { append_diag(diag, "c2_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t s_rv1 = rd.i32(), s_r1 = rd.i32(), s_rv2 = rd.i32(), s_r2 = rd.i32(), s_l2 = rd.i32();
    uint8_t s_ty = rd.u8(); int32_t s_sid = rd.i32(), s_inc = rd.i32();
    int32_t c_rv1 = rd.i32(), c_r1 = rd.i32(), c_rv2 = rd.i32(), c_r2 = rd.i32(), c_l2 = rd.i32();
    uint8_t c_ty = rd.u8(); int32_t c_sid = rd.i32(), c_inc = rd.i32();
    if (!rd.done()) { append_diag(diag, "c2_len"); return false; }
    bool ok = (s_rv1 == 0 && s_r1 == 0 && s_rv2 == 0 && s_r2 == 0 && s_l2 == sz &&
               s_ty == kFrameWindowUpdate && s_sid == 1 && s_inc == sz &&
               c_rv1 == 0 && c_r1 == 0 && c_rv2 == 0 && c_r2 == 0 && c_l2 == sz &&
               c_ty == kFrameWindowUpdate && c_sid == 0 && c_inc == sz);
    if (!ok) append_diag(diag, "c2_fail");
    return ok;
}

static bool check_c3(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    char up = static_cast<char>('A' + (rng() % 26));
    std::string mixed = std::string("x-bad ") + up + "hdr";
    std::string nonup = "x-bad hdr";
    std::string good  = "x-good-hdr-" + std::to_string(rng() % 1000u);
    std::string uponly = std::string("X-") + up + "bad";
    std::vector<uint8_t> req, resp;
    put_str(req, mixed);
    put_str(req, nonup);
    put_str(req, good);
    put_str(req, uponly);
    if (!w.call(OP_C3_HEADER_NAME, req, resp)) { append_diag(diag, "c3_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t r1 = rd.i32(), r2 = rd.i32(), r3 = rd.i32(), r4 = rd.i32(), hr = rd.i32();
    if (!rd.done()) { append_diag(diag, "c3_len"); return false; }
    bool ok = (r1 == 2 && r2 == 0 && r3 == 1 && r4 == 2 && hr == kRetHttpHeader);
    if (!ok) append_diag(diag, "c3_fail");
    return ok;
}

static bool check_c4_connect_cl(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    static const char* kStatuses[] = {"403", "407", "502"};
    std::string st = kStatuses[rng() % 3u];
    uint32_t cl = 5u + static_cast<uint32_t>(rng() % 25u);
    uint32_t big_cl = 500000u + static_cast<uint32_t>(rng() % 500000u);
    uint32_t body_len = 8u + static_cast<uint32_t>(rng() % 48u);
    std::vector<uint8_t> req, resp;
    put_str(req, st);
    put_str(req, std::to_string(cl));
    put_str(req, std::to_string(big_cl));
    put_u32(req, body_len);
    if (!w.call(OP_C4_CONNECT_CL, req, resp)) { append_diag(diag, "c4_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    uint8_t a_hdr = rd.u8(); int32_t a_dr = rd.i32(); uint32_t a_rc = rd.u32(), a_re = rd.u32();
    int32_t b_dr = rd.i32(); uint32_t b_rc = rd.u32(), b_re = rd.u32(), b_cc = rd.u32(), b_ce = rd.u32();
    int32_t c_dr = rd.i32(); uint32_t c_rc = rd.u32();
    if (!rd.done()) { append_diag(diag, "c4_len"); return false; }
    bool a_ok = (a_hdr == 1 && a_dr == 0 && a_rc == 0);
    bool b_ok = (b_dr == 0 && b_rc >= 1 && b_re == kErrProtocolError &&
                 b_cc == 1 && b_ce == kErrProtocolError);
    bool c_ok = (c_dr == 0 && c_rc == 0);
    (void)a_re;
    if (!a_ok) append_diag(diag, "c4_proto_cl_fail");
    if (!b_ok) append_diag(diag, "c4_non2xx_cl_fail");
    if (!c_ok) append_diag(diag, "c4_200_cl_fail");
    return a_ok && b_ok && c_ok;
}

static bool check_c5_priority_len(RpcClient& w, std::string& diag) {
    // 29B (>28B -> ignored -> default u=3 -> s3 wins),
    // 28B (==28B -> parsed -> u=1 -> s1 wins),
    // 3B  (<=28B -> parsed -> u=1 -> s1 wins).
    std::string p_over = "u=1, a, a, a, a, a, a, a, aaa"; // 29 bytes
    std::string p_exact = "u=1, a, a, a, a, a, a, a, aa"; // 28 bytes
    std::string p_short = "u=1";
    std::string p_ref = "u=2";
    std::vector<uint8_t> req, resp;
    put_str(req, p_over);
    put_str(req, p_exact);
    put_str(req, p_short);
    put_str(req, p_ref);
    if (!w.call(OP_C5_PRIORITY_LEN, req, resp)) { append_diag(diag, "c5_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t s_over = rd.i32(), s_exact = rd.i32(), s_short = rd.i32();
    if (!rd.done()) { append_diag(diag, "c5_len"); return false; }
    bool ok = (s_over == 3 && s_exact == 1 && s_short == 1);
    if (!ok) {
        append_diag(diag, "c5_fail:" + std::to_string(s_over) + "," +
                          std::to_string(s_exact) + "," + std::to_string(s_short));
    }
    return ok;
}

static bool check_c6_pad_data(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t padlen = 4u + static_cast<uint32_t>(rng() % 28u);
    uint32_t bodylen = 32u + static_cast<uint32_t>(rng() % 96u);
    std::vector<uint8_t> req, resp;
    put_u32(req, padlen);
    put_u32(req, bodylen);
    if (!w.call(OP_C6_PAD_DATA, req, resp)) { append_diag(diag, "c6_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t rv1 = rd.i32(); uint32_t c1 = rd.u32(); uint8_t t1 = rd.u8();
    int32_t rv2 = rd.i32(); uint32_t c2 = rd.u32(); auto ts1 = rd.bytes();
    int32_t rv3 = rd.i32(); uint32_t c3 = rd.u32(); auto ts2 = rd.bytes();
    if (!rd.done()) { append_diag(diag, "c6_len"); return false; }
    bool ok = (rv1 == 0 && c1 == 1 && t1 == kFrameHeaders &&
               rv2 == 0 && c2 == 2 && ts1.size() == 2 &&
               ts1[0] == kFrameHeaders && ts1[1] == kFrameHeaders &&
               rv3 == 0 && c3 == 2 && ts2.size() == 2 &&
               ts2[0] == kFrameHeaders && ts2[1] == 0x00u);
    if (!ok) append_diag(diag, "c6_fail");
    return ok;
}

static bool check_c7_reset_active(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t limit = 1u + static_cast<uint32_t>(rng() % 4u);
    std::vector<uint8_t> req, resp;
    put_u32(req, limit);
    if (!w.call(OP_C7_RESET_ACTIVE_CNT, req, resp)) { append_diag(diag, "c7_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t rst_rv = rd.i32(), rv1 = rd.i32(); uint32_t ga1 = rd.u32(); uint8_t st3 = rd.u8();
    int32_t send_rv = rd.i32(); uint32_t num_after = rd.u32();
    int32_t rv2 = rd.i32(); uint32_t ga2 = rd.u32();
    int32_t grv = rd.i32(); uint32_t gib = rd.u32(); uint8_t gt = rd.u8(); uint32_t gerr = rd.u32(); uint32_t gob_sz = rd.u32();
    if (!rd.done()) { append_diag(diag, "c7_len"); return false; }
    bool ok = (rst_rv == 0 && rv1 == kRetIgnHdrBlock &&
               (ga1 & kGoawayTermOnSend) == 0 && st3 == 0 &&
               send_rv == 0 && num_after == (limit - 1u) &&
               rv2 == kRetIgnHdrBlock && (ga2 & kGoawayTermOnSend) != 0 &&
               (grv == 0 || grv == kRetIgnHdrBlock) && gib == kIbIgnAll &&
               gt == kFrameGoaway && gerr == kErrEnhanceCalm && gob_sz == 1u);
    if (!ok) {
        append_diag(diag, "c7_fail:rst=" + std::to_string(rst_rv) +
                          ",rv1=" + std::to_string(rv1) +
                          ",ga1=" + std::to_string(ga1) +
                          ",st3=" + std::to_string(st3) +
                          ",send=" + std::to_string(send_rv) +
                          ",num=" + std::to_string(num_after) +
                          ",exp_num=" + std::to_string(limit - 1u) +
                          ",rv2=" + std::to_string(rv2) +
                          ",ga2=" + std::to_string(ga2) +
                          ",grv=" + std::to_string(grv) +
                          ",gib=" + std::to_string(gib) +
                          ",gt=" + std::to_string(gt) +
                          ",gerr=" + std::to_string(gerr) +
                          ",gob_sz=" + std::to_string(gob_sz));
    }
    return ok;
}

static bool check_c8_rst_close(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t cl = 20u + static_cast<uint32_t>(rng() % 50u);
    std::vector<uint8_t> req, resp;
    put_str(req, std::to_string(cl));
    put_u32(req, 10u);
    if (!w.call(OP_C8_RST_CLOSE_ERR, req, resp)) { append_diag(diag, "c8_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    uint32_t cst = rd.u32(), cc0 = rd.u32(), cc1 = rd.u32(), ce = rd.u32();
    uint32_t sst = rd.u32(), sc0 = rd.u32(), sc1 = rd.u32(), se = rd.u32();
    if (!rd.done()) { append_diag(diag, "c8_len"); return false; }
    bool ok = (cst == kStreamClosing && cc0 == 0 && cc1 == 1 && ce == kErrProtocolError &&
               sst == kStreamClosing && sc0 == 0 && sc1 == 1 && se == kErrProtocolError);
    if (!ok) append_diag(diag, "c8_fail");
    return ok;
}

static bool check_c9_max_hdr_list(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    size_t vlen = 40u + static_cast<size_t>(rng() % 64u);
    std::string val(vlen, static_cast<char>('a' + (rng() % 26)));
    uint32_t hdr_sz = (5u + 1u + 32u) + (7u + 3u + 32u) + (10u + 9u + 32u) +
                      (7u + 5u + 32u) + static_cast<uint32_t>(7u + vlen + 32u);
    uint32_t split_at = 1u + static_cast<uint32_t>(rng() % 4u);
    std::vector<uint8_t> req, resp;
    put_str(req, val);
    put_u32(req, hdr_sz);
    put_u32(req, split_at);
    if (!w.call(OP_C9_MAX_HDR_LIST, req, resp)) { append_diag(diag, "c9_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t e_nr = rd.i32(), e_bl = rd.i32(); uint8_t e_ob = rd.u8();
    int32_t o_nr = rd.i32(), o_bl = rd.i32(); uint8_t o_t = rd.u8(); int32_t o_sid = rd.i32(); uint32_t o_err = rd.u32();
    int32_t c_nr = rd.i32(), c_bl = rd.i32(); uint8_t c_t = rd.u8(); int32_t c_sid = rd.i32(); uint32_t c_err = rd.u32();
    if (!rd.done()) { append_diag(diag, "c9_len"); return false; }
    bool ok = (e_bl > 0 && e_nr == e_bl && e_ob == 0 &&
               o_bl > 0 && o_nr == o_bl && o_t == kFrameRstStream && o_sid == 1 && o_err == kErrProtocolError &&
               c_bl > 0 && c_nr == c_bl && c_t == kFrameRstStream && c_sid == 1 && c_err == kErrProtocolError);
    if (!ok) append_diag(diag, "c9_fail");
    return ok;
}

static bool check_c10_inc_sched(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> req, resp;
    if (!w.call(OP_C10_INC_SCHED_FAIRNESS, req, resp)) { append_diag(diag, "c10_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    uint8_t ok_flag = rd.u8();
    int32_t r2 = rd.i32(), r3 = rd.i32(), r4 = rd.i32();
    uint32_t s1_frames = rd.u32();
    if (!rd.done()) { append_diag(diag, "c10_len"); return false; }
    bool ok = (ok_flag == 1 && r2 == 1 && r3 == 3 && r4 == 5 && s1_frames == 4);
    if (!ok) {
        append_diag(diag, "c10_fail:" + std::to_string(ok_flag) + "," +
                          std::to_string(r2) + "," + std::to_string(r3) + "," +
                          std::to_string(r4) + "," + std::to_string(s1_frames));
    }
    return ok;
}

static bool check_c11_flow_ctrl(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t win = 16384u + static_cast<uint32_t>((rng() % 512u) * 16u);
    std::vector<uint8_t> req, resp;
    put_u32(req, win);
    if (!w.call(OP_C11_FLOW_CTRL_REDUCE, req, resp)) { append_diag(diag, "c11_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t fa1 = rd.i32(), fa2 = rd.i32(), ack_rv = rd.i32(), dr_a = rd.i32(), wr_a = rd.i32();
    uint32_t ga1 = rd.u32(), ac1 = rd.u32(), ainc1 = rd.u32();
    int32_t s_rv = rd.i32(); uint32_t sc1 = rd.u32(), sinc1 = rd.u32(), sc2 = rd.u32(), sc3 = rd.u32(), sinc3 = rd.u32();
    int32_t c_rv = rd.i32(); uint32_t cc1 = rd.u32(), cinc1 = rd.u32(), cc2 = rd.u32(), cc3 = rd.u32(), cinc3 = rd.u32();
    if (!rd.done()) { append_diag(diag, "c11_len"); return false; }
    bool a_ok = (fa1 == 0 && fa2 == 0 && ack_rv == 9 && dr_a == 0 &&
                 wr_a == 1 && ga1 == 0 && ac1 == 2 && ainc1 == 49152u);
    bool b1_ok = (s_rv == 0 && sc1 == 1 && sinc1 == win &&
                  sc2 == 0 && sc3 == 1 && sinc3 == win - 1u);
    bool b2_ok = (c_rv == 0 && cc1 == 1 && cinc1 == win &&
                  cc2 == 0 && cc3 == 1 && cinc3 == win - 1u);
    if (!a_ok) append_diag(diag, "c11_spurious_fc_fail:" + std::to_string(ga1) + "," + std::to_string(ac1) + "," + std::to_string(ainc1));
    if (!b1_ok) append_diag(diag, "c11_stream_consume_fail:" + std::to_string(sc1) + "," + std::to_string(sinc1) + "," + std::to_string(sc2) + "," + std::to_string(sc3) + "," + std::to_string(sinc3));
    if (!b2_ok) append_diag(diag, "c11_conn_consume_fail:" + std::to_string(cc1) + "," + std::to_string(cinc1) + "," + std::to_string(cc2) + "," + std::to_string(cc3) + "," + std::to_string(cinc3));
    return a_ok && b1_ok && b2_ok;
}

static bool check_c12_interop(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> req, resp;
    if (!w.call(OP_C12_JOINT_INTEROP, req, resp)) { append_diag(diag, "c12_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t ar = rd.i32();
    uint32_t a_id = rd.u32(); uint8_t a_win = rd.u8(), a_pad = rd.u8(), a_hdr = rd.u8(), a_ep = rd.u8(), a_awu = rd.u8();
    uint32_t a_mhl = rd.u32(), a_pl = rd.u32();
    int32_t br = rd.i32();
    uint32_t b_id = rd.u32(); uint8_t b_win = rd.u8(), b_pad = rd.u8(), b_hdr = rd.u8(), b_ep = rd.u8(), b_awu = rd.u8();
    uint32_t b_mhl = rd.u32(), b_pl = rd.u32(), b_mcs = rd.u32();
    uint8_t cfg_ok = rd.u8();
    if (!rd.ok) { append_diag(diag, "c12_trunc_hdr"); return false; }

    bool a_match = (ar == 0 && a_id == kTargetContractId && a_win == kTargetWinMode &&
                    a_pad == kTargetPadPolicy && a_hdr == kTargetHdrMode &&
                    a_ep == kTargetExtpriMode &&
                    a_awu == kTargetAutoWU && a_mhl == kTargetMaxHdrSz && a_pl == kTargetPadLen);
    bool b_match = (br == 0 && b_id == kTargetContractId && b_win == kTargetWinMode &&
                    b_pad == kTargetPadPolicy && b_hdr == kTargetHdrMode &&
                    b_ep == kTargetExtpriMode &&
                    b_awu == kTargetAutoWU && b_mhl == kTargetMaxHdrSz &&
                    b_pl == kTargetPadLen && b_mcs == kTargetMaxStreams);
    if (!a_match || !b_match) {
        append_diag(diag, "c12_contract_mismatch:a=" + std::to_string(a_id) + ",b=" + std::to_string(b_id));
        return false;
    }
    if (cfg_ok != 1) { append_diag(diag, "c12_init_fail"); return false; }

    int32_t s1_rv = rd.i32(), r1_rv = rd.i32();
    uint32_t df1 = rd.u32(), res_hdrs = rd.u32();
    int32_t bad_rv = rd.i32();
    int32_t s3_rv = rd.i32(), r3_rv = rd.i32();
    uint32_t dbytes = rd.u32(), df2 = rd.u32();
    int32_t ack_rv = rd.i32(), cli_win = rd.i32();
    uint32_t rst_cnt = rd.u32(), rst_err = rd.u32();
    if (!rd.done()) { append_diag(diag, "c12_len"); return false; }

    // 128B DATA payload + 8B padding (padlen field + 7 pad bytes) = 136B flow-controlled.
    bool ok = (s1_rv == 0 && r1_rv == 0 &&
               df1 == 0 && res_hdrs >= 2 &&
               bad_rv == kRetHttpHeader &&
               s3_rv == 0 && r3_rv == 0 &&
               dbytes == 128 && df2 == 1 &&
               ack_rv == 0 && cli_win == kInitialWinSize + 4096 - 136 &&
               rst_cnt >= 1 && rst_err == kErrProtocolError);
    if (!ok) {
        std::ostringstream cs;
        cs << "c12_interop_fail:" << s1_rv << "," << r1_rv << "," << df1 << ","
           << res_hdrs << "," << bad_rv << "," << s3_rv << "," << r3_rv << ","
           << dbytes << "," << df2 << "," << ack_rv << "," << cli_win << ","
           << rst_cnt << "," << rst_err;
        append_diag(diag, cs.str());
    }
    return ok;
}

static bool check_c13_alpha_trailer_host(RpcClient& w, std::mt19937_64& rng, std::string& diag) {
    uint32_t r1 = static_cast<uint32_t>(rng() % 900000u + 100000u);
    uint32_t r2 = static_cast<uint32_t>(rng() % 900000u + 100000u);
    std::string host = "h" + std::to_string(r1) + ".example.test";
    std::string tok = "tok" + std::to_string(r2);
    std::vector<uint8_t> req, resp;
    put_str(req, host);
    put_str(req, tok);
    if (!w.call(OP_C13_ALPHA_TRAILER_HOST, req, resp)) { append_diag(diag, "c13_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    int32_t rv1 = rd.i32(), len1 = rd.i32(), rv2 = rd.i32(), len2 = rd.i32();
    uint8_t ob_a = rd.u8();
    uint32_t tot_hdrs = rd.u32(), host_cnt = rd.u32(), csum_cnt = rd.u32();
    auto csum_val = rd.bytes();
    int32_t rv3 = rd.i32(), len3 = rd.i32();
    uint8_t ob_b = rd.u8();
    uint32_t req_host_cnt = rd.u32();
    auto req_host_val = rd.bytes();
    if (!rd.done()) { append_diag(diag, "c13_len"); return false; }
    std::string got_csum(csum_val.begin(), csum_val.end());
    std::string got_host(req_host_val.begin(), req_host_val.end());
    bool a_ok = (len1 > 0 && rv1 == len1 && len2 > 0 && rv2 == len2 &&
                 ob_a == 0 && tot_hdrs == 1 && host_cnt == 0 &&
                 csum_cnt == 1 && got_csum == tok);
    bool b_ok = (len3 > 0 && rv3 == len3 && ob_b == 0 &&
                 req_host_cnt == 1 && got_host == host);
    if (!a_ok) {
        append_diag(diag, "c13_trailer_host_fail:rv2=" + std::to_string(rv2) +
                          ",len2=" + std::to_string(len2) +
                          ",ob=" + std::to_string(ob_a) +
                          ",tot=" + std::to_string(tot_hdrs) +
                          ",host=" + std::to_string(host_cnt) +
                          ",csum=" + std::to_string(csum_cnt));
    }
    if (!b_ok) {
        append_diag(diag, "c13_req_host_fail:rv3=" + std::to_string(rv3) +
                          ",ob=" + std::to_string(ob_b) +
                          ",host=" + std::to_string(req_host_cnt));
    }
    return a_ok && b_ok;
}

static bool check_c14_beta_rst_closed_goaway(RpcClient& w, std::string& diag) {
    std::vector<uint8_t> req, resp;
    if (!w.call(OP_C14_BETA_RST_CLOSED_GOAWAY, req, resp)) { append_diag(diag, "c14_rpc"); return false; }
    Reader rd{resp.data(), resp.size(), 0, true};
    uint8_t s1_closed = rd.u8(); int32_t rv1 = rd.i32(); uint32_t cnt1 = rd.u32();
    int32_t rv3a = rd.i32(); uint32_t cnt3a = rd.u32(); uint8_t s3_closed = rd.u8();
    int32_t rv3b = rd.i32(); uint32_t cnt3b = rd.u32();
    int32_t ga1_rv = rd.i32(), ga2_rv = rd.i32(), send_rv = rd.i32();
    uint32_t ga_cnt = rd.u32();
    std::vector<int32_t> ga_sids;
    std::vector<uint32_t> ga_errs;
    for (uint32_t i = 0; i < ga_cnt && i < 8; ++i) {
        ga_sids.push_back(rd.i32());
        ga_errs.push_back(rd.u32());
    }
    uint32_t close_cnt = rd.u32();
    std::vector<int32_t> closed_sids;
    for (uint32_t i = 0; i < close_cnt && i < 8; ++i) {
        closed_sids.push_back(rd.i32());
    }
    uint8_t s1_alive = rd.u8(), s3_gone = rd.u8();
    if (!rd.done()) { append_diag(diag, "c14_len"); return false; }
    bool a_ok = (s1_closed == 1 && rv1 == 13 && cnt1 == 0 &&
                 rv3a == 13 && cnt3a == 1 && s3_closed == 1 &&
                 rv3b == 13 && cnt3b == 0);
    bool b_ok = (ga1_rv == 0 && ga2_rv == 0 && send_rv == 0 &&
                 ga_cnt == 2 && ga_sids.size() == 2 &&
                 ga_sids[0] == 1 && ga_sids[1] == 1 &&
                 ga_errs[0] == kErrNoError && ga_errs[1] == kErrNoError &&
                 close_cnt == 1 && closed_sids.size() == 1 &&
                 closed_sids[0] == 3 && s1_alive == 1 && s3_gone == 1);
    if (!a_ok) {
        append_diag(diag, "c14_rst_closed_fail:s1c=" + std::to_string(s1_closed) +
                          ",cnt1=" + std::to_string(cnt1) +
                          ",cnt3a=" + std::to_string(cnt3a) +
                          ",s3c=" + std::to_string(s3_closed) +
                          ",cnt3b=" + std::to_string(cnt3b));
    }
    if (!b_ok) {
        std::ostringstream bs;
        bs << "c14_goaway_id_fail:ga_cnt=" << ga_cnt;
        for (size_t i = 0; i < ga_sids.size(); ++i) bs << ",sid" << i << "=" << ga_sids[i];
        bs << ",cc=" << close_cnt << ",s1a=" << int(s1_alive) << ",s3g=" << int(s3_gone);
        append_diag(diag, bs.str());
    }
    return a_ok && b_ok;
}

// =============================================================================
// Compilation Helpers
// =============================================================================

static bool build_project(const std::string& work_app, const std::string& out_dir,
                          const std::string& worker_src, bool sanitize,
                          std::string& out_worker_exe, std::string& err) {
    if (!mkdir_mode(out_dir, 0755) || !chown_tree_simple(out_dir, kNobodyUid, kNobodyGid)) {
        err = "mkdir_out_failed";
        return false;
    }
    std::string ng_obj = out_dir + "/nghttp2";
    if (!mkdir_mode(ng_obj, 0755) || !chown_tree_simple(ng_obj, kNobodyUid, kNobodyGid)) {
        err = "mkdir_ngobj_failed";
        return false;
    }
    std::string san = sanitize
        ? "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer "
        : "-O2 ";
    std::string ng_dir = work_app + "/vendor/nghttp2/lib";
    std::string lib_a = out_dir + "/libnghttp2.a";
    std::string alpha_o = out_dir + "/alpha_gateway.o";
    std::string beta_o = out_dir + "/beta_ingress.o";
    out_worker_exe = out_dir + "/worker";

    std::string cmd =
        "set -euo pipefail; "
        "pids=(); objs=(); "
        "for f in '" + ng_dir + "'/*.c; do "
        "  o='" + ng_obj + "'/$(basename \"$f\" .c).o; objs+=(\"$o\"); "
        "  /usr/bin/gcc " + san + "-std=c11 -D_DEFAULT_SOURCE -DHAVE_CONFIG_H -DBUILDING_NGHTTP2 -DNGHTTP2_STATICLIB "
        "    -I'" + work_app + "' -I'" + ng_dir + "' -I'" + ng_dir + "/includes' -c \"$f\" -o \"$o\" & "
        "  pids+=($!); "
        "done; "
        "rc=0; for p in \"${pids[@]}\"; do wait \"$p\" || rc=1; done; "
        "[ \"$rc\" -eq 0 ]; "
        "rm -f '" + lib_a + "'; /usr/bin/ar rcs '" + lib_a + "' \"${objs[@]}\"; "
        "/usr/bin/gcc " + san + "-std=c11 -D_DEFAULT_SOURCE -DHAVE_CONFIG_H -DNGHTTP2_STATICLIB "
        "  -I'" + work_app + "/include' -I'" + work_app + "' -I'" + ng_dir + "' -I'" + ng_dir + "/includes' "
        "  -c '" + work_app + "/src/alpha_gateway.c' -o '" + alpha_o + "'; "
        "/usr/bin/gcc " + san + "-std=c11 -D_DEFAULT_SOURCE -DHAVE_CONFIG_H -DNGHTTP2_STATICLIB "
        "  -I'" + work_app + "/include' -I'" + work_app + "' -I'" + ng_dir + "' -I'" + ng_dir + "/includes' "
        "  -c '" + work_app + "/src/beta_ingress.c' -o '" + beta_o + "'; "
        "/usr/bin/gcc " + san + "-std=c11 -D_DEFAULT_SOURCE -DHAVE_CONFIG_H -DNGHTTP2_STATICLIB "
        "  -I'" + work_app + "/include' -I'" + work_app + "' -I'" + ng_dir + "' -I'" + ng_dir + "/includes' "
        "  '" + worker_src + "' '" + alpha_o + "' '" + beta_o + "' '" + lib_a + "' -o '" + out_worker_exe + "'";

    auto pr = run_proc("/bin/bash", {"/bin/bash", "-c", cmd}, out_dir, true, 90);
    if (pr.rc != 0) {
        err = trim(pr.output).substr(0, 400);
        return false;
    }
    return true;
}

static void emit_result(bool ok, const std::string& details_json) {
    std::string payload = std::string("{\"ok\":") + (ok ? "true" : "false") +
                          ",\"details\":" + details_json + "}\n";
    const char* local = std::getenv("DG_LOCAL_TEST");
    int fd = (local && std::strcmp(local, "1") == 0) ? STDOUT_FILENO : 3;
    (void)write_all(fd, payload.data(), payload.size());
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        emit_result(false, "{\"error\":\"missing_app_dir\"}");
        return 0;
    }
    std::string app_dir = argv[1];

    char tmpl[] = "/tmp/sg04_hc_XXXXXX";
    char* td = ::mkdtemp(tmpl);
    if (!td) {
        emit_result(false, "{\"error\":\"mkdtemp_failed\"}");
        return 0;
    }
    std::string tmp_dir = td;
    g_sandbox_tmpdir = tmp_dir;
    if (::chmod(tmp_dir.c_str(), 0711) != 0) {
        make_writable_and_remove(tmp_dir);
        emit_result(false, "{\"error\":\"tmpdir_chmod_failed\"}");
        return 0;
    }

    std::string work_app = tmp_dir + "/work_app";
    std::string copy_err;
    if (!copy_tree_clean(app_dir, work_app, copy_err)) {
        make_writable_and_remove(tmp_dir);
        emit_result(false, "{\"error\":\"copy_failed\",\"diag\":\"" + json_escape(copy_err) + "\"}");
        return 0;
    }

    std::string audit_err;
    bool audit_ok = audit_solver_sources(work_app, audit_err);
    bool elf_ok = false;
    std::string elf_err;
    bool rpc_ok = false;
    bool c1 = false, c2 = false, c3 = false, c4 = false;
    bool c5 = false, c6 = false, c7 = false, c8 = false;
    bool c9 = false, c10 = false, c11 = false, c12 = false;
    bool c13 = false, c14 = false;
    std::string diag;

    std::string worker_src = tmp_dir + "/worker.c";
    std::string o2_dir = tmp_dir + "/build_o2";
    std::string san_dir = tmp_dir + "/build_san";
    std::string worker_o2, worker_san;

    // Harden solver source tree to root:root read-only before running compiler or worker.
    if (!chown_and_harden_tree(work_app, 0, 0) ||
        !write_file_bytes(worker_src, kWorkerC, 0444) ||
        (::geteuid() == 0 && ::lchown(worker_src.c_str(), 0, 0) != 0)) {
        audit_ok = false;
        audit_err = "harden_src_failed";
    }

    if (audit_ok) {
        std::string b_err;
        bool o2_ok = build_project(work_app, o2_dir, worker_src, false, worker_o2, b_err);
        if (!o2_ok) {
            append_diag(diag, "o2_build_fail:" + b_err);
        } else {
            int oc = 0, lc = 0;
            elf_ok = audit_elf_tree_recursive(o2_dir, "build_o2", true, oc, lc, elf_err) &&
                     oc >= 28 && lc >= 1;
            if (!elf_ok && elf_err.empty()) elf_err = "unexpected_elf_counts";
        }

        if (o2_ok && elf_ok) {
            bool san_built = build_project(work_app, san_dir, worker_src, true, worker_san, b_err);
            if (!san_built) {
                append_diag(diag, "san_build_fail:" + b_err);
            } else {
                int soc = 0, slc = 0;
                std::string san_elf_err;
                bool san_elf_ok = audit_elf_tree_recursive(san_dir, "build_san", false, soc, slc, san_elf_err) &&
                                  soc >= 28 && slc >= 1;
                if (!san_elf_ok) {
                    elf_ok = false;
                    elf_err = san_elf_err.empty() ? "san_elf_counts" : san_elf_err;
                } else {
                    // Harden both build directories to root:root read-only (keeping worker 0555).
                    bool h_ok = chown_and_harden_tree(o2_dir, 0, 0, worker_o2) &&
                                chown_and_harden_tree(san_dir, 0, 0, worker_san);
                    if (!h_ok) {
                        append_diag(diag, "harden_build_failed");
                    } else {
                        std::mt19937_64 rng(seed_from_urandom());
                        RpcClient w;
                        if (!w.spawn(worker_san, "/", true)) {
                            append_diag(diag, "worker_spawn_fail");
                        } else {
                            c1 = check_c1(w, rng, diag);
                            c2 = check_c2(w, rng, diag);
                            c3 = check_c3(w, rng, diag);
                            c4 = check_c4_connect_cl(w, rng, diag);
                            c5 = check_c5_priority_len(w, diag);
                            c6 = check_c6_pad_data(w, rng, diag);
                            c7 = check_c7_reset_active(w, rng, diag);
                            c8 = check_c8_rst_close(w, rng, diag);
                            c9 = check_c9_max_hdr_list(w, rng, diag);
                            c10 = check_c10_inc_sched(w, diag);
                            c11 = check_c11_flow_ctrl(w, rng, diag);
                            c12 = check_c12_interop(w, diag);
                            c13 = check_c13_alpha_trailer_host(w, rng, diag);
                            c14 = check_c14_beta_rst_closed_goaway(w, diag);
                            bool clean = w.finish_clean(10000);
                            rpc_ok = clean && !w.protocol_error;
                            if (!clean) {
                                append_diag(diag, "worker_unclean:rc=" + std::to_string(w.exit_rc) +
                                            ",err=" + w.stderr_buf.substr(0, 200));
                            }
                        }
                    }
                }
            }
        } else if (!elf_ok && !elf_err.empty()) {
            append_diag(diag, "elf_guard:" + elf_err);
        }
    } else {
        append_diag(diag, "audit:" + audit_err);
    }

    bool final_ok = audit_ok && elf_ok && rpc_ok &&
                    c1 && c2 && c3 && c4 && c5 && c6 &&
                    c7 && c8 && c9 && c10 && c11 && c12 &&
                    c13 && c14;

    make_writable_and_remove(tmp_dir);

    std::ostringstream d;
    d << "{"
      << "\"c1_alpha_window_credit\":" << (c1 ? "true" : "false") << ","
      << "\"c2_alpha_data_stall\":" << (c2 ? "true" : "false") << ","
      << "\"c3_alpha_header_name\":" << (c3 ? "true" : "false") << ","
      << "\"c4_alpha_connect_cl\":" << (c4 ? "true" : "false") << ","
      << "\"c5_alpha_priority_len\":" << (c5 ? "true" : "false") << ","
      << "\"c6_beta_pad_data\":" << (c6 ? "true" : "false") << ","
      << "\"c7_beta_reset_active_cnt\":" << (c7 ? "true" : "false") << ","
      << "\"c8_beta_rst_close_err\":" << (c8 ? "true" : "false") << ","
      << "\"c9_beta_max_hdr_list\":" << (c9 ? "true" : "false") << ","
      << "\"c10_beta_inc_sched_fairness\":" << (c10 ? "true" : "false") << ","
      << "\"c11_beta_flow_ctrl_window_reduce\":" << (c11 ? "true" : "false") << ","
      << "\"c12_joint_interop_contract_asan\":" << (c12 ? "true" : "false") << ","
      << "\"c13_alpha_trailer_host\":" << (c13 ? "true" : "false") << ","
      << "\"c14_beta_rst_closed_and_goaway_id\":" << (c14 ? "true" : "false") << ","
      << "\"static_audit_ok\":" << (audit_ok ? "true" : "false") << ","
      << "\"elf_guard_ok\":" << (elf_ok ? "true" : "false") << ","
      << "\"rpc_ok\":" << (rpc_ok ? "true" : "false") << ","
      << "\"diag\":\"" << json_escape(diag.substr(0, 600)) << "\""
      << "}";
    emit_result(final_ok, d.str());
    return 0;
}
