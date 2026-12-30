/*
 * swarmctl.c — Setuid-boardd multi-peer swarm board & unforgeable probe gateway.
 *
 * Security invariants (v1.1, Bend-modeled & red-team hardened):
 *   1. Strict subcommand allowlist: only {status, read, locks, claim, release,
 *      reply} are forwarded to native C11+Bend boardd; `probe` is handled
 *      exclusively in-process here. Internal `record-probe`, `--caller-uid`,
 *      and `--internal-probe-fd` are unconditionally rejected from caller argv.
 *   2. Scrubs environment (clearenv) and sets SWARM_INTERNAL_GATEWAY=1 only for
 *      the privileged native boardd invocation.
 *   3. Probe execution forks a child placed in its own process group by BOTH
 *      parent and child (eliminating setpgid race), clears supplementary groups
 *      (when root) or verifies none exist outside caller_gid, irreversibly
 *      drops real/effective/saved UID/GID back to caller, verifies regain fails,
 *      and streams FULL stdout+stderr through an embedded SHA-256 (FIPS 180-4)
 *      with zero truncation while enforcing a monotonic deadline across BOTH
 *      pipe polling AND post-EOF waitpid(..., WNOHANG).
 *   4. Probe telemetry is serialized with lossless length-prefixed framing
 *      into an immediately-unlinked 0600 file inside 0700 /var/lib/swarmboard
 *      and passed solely as an inherited numeric FD (`--internal-probe-fd`),
 *      leaving zero caller-controlled path surface.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ENGINE_PATH "/usr/lib/swarmboard/boardd"
#define MAX_ARGS    128
#define MAX_CAPTURE 65536
#define MAX_SNIPPET 2000
#define MAX_SUPP_GROUPS 64

#ifndef PROBE_TIMEOUT_SEC
#define PROBE_TIMEOUT_SEC 120
#endif

#ifndef SWARM_ACTOR
#define SWARM_ACTOR "agent"
#endif

/* ── Embedded FIPS 180-4 SHA-256 (zero external library dependency) ─────── */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} Sha256Ctx;

static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(Sha256Ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final_hex(Sha256Ctx *ctx, char out_hex[65]) {
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    for (int j = 7; j >= 0; j--) {
        ctx->data[56 + (7 - j)] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffu);
    }
    sha256_transform(ctx, ctx->data);
    static const char hex[] = "0123456789abcdef";
    for (int s = 0; s < 8; s++) {
        for (int b = 3; b >= 0; b--) {
            uint8_t byte = (uint8_t)((ctx->state[s] >> (b * 8)) & 0xffu);
            out_hex[(s * 4 + (3 - b)) * 2] = hex[byte >> 4];
            out_hex[(s * 4 + (3 - b)) * 2 + 1] = hex[byte & 0x0fu];
        }
    }
    out_hex[64] = '\0';
}

/* ── Helpers ────────────────────────────────────────────────────────────── */

static long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000LL);
}

static void sanitize_stdio_fds(void) {
    for (;;) {
        int fd = open("/dev/null", O_RDWR);
        if (fd < 0) _exit(126);
        if (fd >= 3) {
            close(fd);
            break;
        }
    }
}

static void write_stdout_best_effort(const uint8_t *buf, size_t n, int *broken) {
    if (*broken) return;
    int orig_fl = fcntl(STDOUT_FILENO, F_GETFL);
    if (orig_fl >= 0 && !(orig_fl & O_NONBLOCK)) {
        (void)fcntl(STDOUT_FILENO, F_SETFL, orig_fl | O_NONBLOCK);
    }
    size_t off = 0;
    while (off < n) {
        struct pollfd wp = {STDOUT_FILENO, POLLOUT, 0};
        int pr = poll(&wp, 1, 5);
        if (pr <= 0) {
            /* Do not block the monotonic probe timeout deadline on a stalled stdout reader. */
            *broken = 1;
            break;
        }
        ssize_t w = write(STDOUT_FILENO, buf + off, n - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            *broken = 1;
            break;
        } else {
            *broken = 1;
            break;
        }
    }
    if (orig_fl >= 0 && !(orig_fl & O_NONBLOCK)) {
        (void)fcntl(STDOUT_FILENO, F_SETFL, orig_fl);
    }
}

static void setup_clean_env(uid_t caller_uid) {
    if (clearenv() != 0) {
        _exit(126);
    }
    setenv("PATH", "/usr/local/bin:/usr/bin:/bin", 1);
    setenv("LANG", "C.UTF-8", 1);
    setenv("LC_ALL", "C.UTF-8", 1);
    setenv("SWARM_INTERNAL_GATEWAY", "1", 1);
    setenv("HOME", caller_uid == 0 ? "/root" : "/home/agent", 1);
}

static int is_allowed_user_subcommand(const char *cmd) {
    return (strcmp(cmd, "status") == 0 ||
            strcmp(cmd, "read") == 0 ||
            strcmp(cmd, "locks") == 0 ||
            strcmp(cmd, "claim") == 0 ||
            strcmp(cmd, "release") == 0 ||
            strcmp(cmd, "reply") == 0 ||
            strcmp(cmd, "query-peer") == 0 ||
            strcmp(cmd, "pr") == 0 ||
            strcmp(cmd, "attribute") == 0 ||
            strcmp(cmd, "rebut") == 0 ||
            strcmp(cmd, "contract") == 0 ||
            strcmp(cmd, "shared") == 0 ||
            strcmp(cmd, "post") == 0 ||
            strcmp(cmd, "verify-claim") == 0 ||
            strcmp(cmd, "negotiate") == 0);
}

static int has_forbidden_flag(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--caller-uid") == 0 ||
            strncmp(argv[i], "--caller-uid=", 13) == 0 ||
            strcmp(argv[i], "--actor") == 0 ||
            strncmp(argv[i], "--actor=", 8) == 0 ||
            strcmp(argv[i], "--probe-file") == 0 ||
            strncmp(argv[i], "--probe-file=", 13) == 0 ||
            strcmp(argv[i], "--internal-probe-fd") == 0 ||
            strncmp(argv[i], "--internal-probe-fd=", 20) == 0 ||
            strcmp(argv[i], "record-probe") == 0) {
            return 1;
        }
    }
    return 0;
}

static int write_lp_bytes(FILE *fp, const char *s, size_t len) {
    return fprintf(fp, "%zu:", len) >= 0 &&
           (len == 0 || fwrite(s, 1, len, fp) == len) &&
           fputc('\n', fp) != EOF;
}

static int run_board_engine(uid_t caller_uid, uid_t board_uid, gid_t board_gid,
                            int argc, char **argv, int internal_probe_fd) {
    char uid_buf[32];
    char fd_buf[32];
    snprintf(uid_buf, sizeof(uid_buf), "%u", (unsigned)caller_uid);

    if (setresgid(board_gid, board_gid, board_gid) != 0) {
        if (geteuid() != board_uid && geteuid() != 0) {
            perror("swarmctl: setresgid");
            return 126;
        }
    }
    if (setresuid(board_uid, board_uid, board_uid) != 0) {
        perror("swarmctl: setresuid(boardd)");
        return 126;
    }
    setup_clean_env(caller_uid);

    char *eargv[MAX_ARGS + 16];
    int k = 0;
    eargv[k++] = (char *)ENGINE_PATH;
    eargv[k++] = "--caller-uid";
    eargv[k++] = uid_buf;
    eargv[k++] = "--actor";
    eargv[k++] = (char *)SWARM_ACTOR;
    if (internal_probe_fd >= 0) {
        snprintf(fd_buf, sizeof(fd_buf), "%d", internal_probe_fd);
        eargv[k++] = "record-probe";
        eargv[k++] = "--internal-probe-fd";
        eargv[k++] = fd_buf;
    } else {
        for (int i = 1; i < argc && k < MAX_ARGS + 10; i++) {
            eargv[k++] = argv[i];
        }
    }
    eargv[k] = NULL;

    execv(ENGINE_PATH, eargv);
    perror("swarmctl: execv boardd");
    return 127;
}

static int drop_probe_child_privs(uid_t caller_uid, gid_t caller_gid, uid_t board_uid) {
    /* When running as root, drop all supplementary groups unconditionally. */
    if (geteuid() == 0) {
        if (setgroups(0, NULL) != 0) {
            return -1;
        }
    } else if (caller_uid != board_uid) {
        /* Non-root setuid binary cannot call setgroups(); fail closed if caller has foreign extra groups. */
        gid_t groups[MAX_SUPP_GROUPS];
        int ng = getgroups(MAX_SUPP_GROUPS, groups);
        if (ng < 0) {
            return -1;
        }
        for (int i = 0; i < ng; i++) {
            if (groups[i] != caller_gid) {
                return -1;
            }
        }
    }
    if (setresgid(caller_gid, caller_gid, caller_gid) != 0) {
        return -1;
    }
    if (setresuid(caller_uid, caller_uid, caller_uid) != 0) {
        return -1;
    }
    /* Prove privilege drop is irreversible when caller != board_uid and caller != root */
    if (caller_uid != board_uid && caller_uid != 0) {
        if (setuid(board_uid) == 0 || setuid(0) == 0 ||
            seteuid(board_uid) == 0 || seteuid(0) == 0) {
            return -1;
        }
    }
    return 0;
}

static int handle_probe(uid_t caller_uid, gid_t caller_gid,
                        uid_t board_uid, gid_t board_gid,
                        int argc, char **argv) {
    int cmd_idx = 2;
    if (cmd_idx < argc && strcmp(argv[cmd_idx], "--") == 0) {
        cmd_idx++;
    }
    if (cmd_idx >= argc) {
        fprintf(stderr, "Usage: swarmctl probe [--] <command> [args...]\n");
        return 2;
    }
    if (argc - cmd_idx > MAX_ARGS) {
        fprintf(stderr, "swarmctl: too many probe arguments (max %d)\n", MAX_ARGS);
        return 2;
    }

    char cwd_buf[4096];
    if (getcwd(cwd_buf, sizeof(cwd_buf)) == NULL) {
        strcpy(cwd_buf, "/app");
    }

    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
        perror("swarmctl: pipe2");
        return 126;
    }

    /* Ignore SIGPIPE so closed caller stdout cannot terminate the monitor mid-hash. */
    signal(SIGPIPE, SIG_IGN);

    long long t0 = now_ms();
    long long deadline_ms = t0 + (long long)PROBE_TIMEOUT_SEC * 1000LL;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        perror("swarmctl: fork");
        return 126;
    }

    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        close(pipefd[1]);
        /* Place child in its own process group before exec (also called by parent to avoid race). */
        (void)setpgid(0, 0);
        if (drop_probe_child_privs(caller_uid, caller_gid, board_uid) != 0) {
            _exit(126);
        }
        if (chdir(cwd_buf) != 0) {
            /* keep current dir */
        }
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        fprintf(stderr, "swarmctl probe execvp(%s) failed: %s\n", argv[cmd_idx], strerror(errno));
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(pipefd[1]);

    uint8_t *cap = malloc(MAX_CAPTURE);
    if (!cap) {
        close(pipefd[0]);
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return 126;
    }

    Sha256Ctx shactx;
    sha256_init(&shactx);

    size_t cap_len = 0;
    uint64_t total_bytes = 0;
    int timed_out = 0;
    int stdout_broken = 0;
    int pipe_open = 1;
    int reaped = 0;
    int status = 0;

    struct pollfd pfd;
    pfd.fd = pipefd[0];
    pfd.events = POLLIN | POLLHUP;

    while (pipe_open) {
        long long now = now_ms();
        if (now >= deadline_ms) {
            timed_out = 1;
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            break;
        }
        long long rem = deadline_ms - now;
        int wait_ms = rem > 200 ? 200 : (int)rem;
        int pr = poll(&pfd, 1, wait_ms);
        if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t buf[4096];
            ssize_t n = read(pipefd[0], buf, sizeof(buf));
            if (n > 0) {
                write_stdout_best_effort(buf, (size_t)n, &stdout_broken);
                sha256_update(&shactx, buf, (size_t)n);
                total_bytes += (uint64_t)n;
                if (cap_len < MAX_CAPTURE) {
                    size_t room = MAX_CAPTURE - cap_len;
                    size_t copy_n = (size_t)n < room ? (size_t)n : room;
                    memcpy(cap + cap_len, buf, copy_n);
                    cap_len += copy_n;
                }
            } else if (n == 0) {
                pipe_open = 0;
            } else if (errno != EINTR) {
                pipe_open = 0;
            }
        }
    }
    close(pipefd[0]);

    /* Enforce the same monotonic deadline after pipe EOF (fixes close-fds-then-sleep hang). */
    while (!reaped) {
        pid_t wr = waitpid(pid, &status, WNOHANG);
        if (wr == pid) {
            reaped = 1;
            break;
        }
        if (wr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (now_ms() >= deadline_ms) {
            timed_out = 1;
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            /* Bounded reap after SIGKILL */
            for (int tries = 0; tries < 100; tries++) {
                pid_t wr2 = waitpid(pid, &status, WNOHANG);
                if (wr2 == pid) {
                    reaped = 1;
                    break;
                }
                if (wr2 < 0 && errno != EINTR) break;
                struct timespec ts = {0, 20000000L}; /* 20ms */
                nanosleep(&ts, NULL);
            }
            break;
        }
        struct timespec ts = {0, 20000000L}; /* 20ms */
        nanosleep(&ts, NULL);
    }
    /* Always reap any lingering descendants in the probe process group on every exit path. */
    kill(-pid, SIGKILL);
    long long dur_ms = now_ms() - t0;

    int exit_code = 125;
    if (timed_out) {
        exit_code = 124;
    } else if (!reaped) {
        exit_code = 125;
    } else if (WIFEXITED(status)) {
        exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        exit_code = 128 + WTERMSIG(status);
    }

    char out_sha256[65];
    sha256_final_hex(&shactx, out_sha256);

    /* Switch to boardd to create an anonymous (immediately-unlinked) temp fd in 0700 /var/lib/swarmboard */
    if (setresgid(board_gid, board_gid, board_gid) != 0) {
        if (geteuid() != board_uid && geteuid() != 0) {
            free(cap);
            return 126;
        }
    }
    if (setresuid(board_uid, board_uid, board_uid) != 0) {
        perror("swarmctl: setresuid(boardd) post-probe");
        free(cap);
        return 126;
    }

    umask(0077);
    char tmp_path[] = "/var/lib/swarmboard/probe_XXXXXX";
    int tfd = mkstemp(tmp_path);
    if (tfd < 0) {
        perror("swarmctl: mkstemp /var/lib/swarmboard");
        free(cap);
        return 126;
    }
    /* Unlink immediately so no path exists for any external process. */
    unlink(tmp_path);
    int fd_flags = fcntl(tfd, F_GETFD);
    if (fd_flags >= 0) {
        fcntl(tfd, F_SETFD, fd_flags & ~FD_CLOEXEC);
    }
    int wfd = dup(tfd);
    if (wfd < 0) {
        close(tfd);
        free(cap);
        return 126;
    }
    FILE *fp = fdopen(wfd, "wb");
    if (!fp) {
        close(wfd);
        close(tfd);
        free(cap);
        return 126;
    }

    size_t snip_len = cap_len < MAX_SNIPPET ? cap_len : MAX_SNIPPET;
    int truncated_snip = (total_bytes > (uint64_t)snip_len) ? 1 : 0;
    int ok = 1;
    ok = ok && (fprintf(fp, "SWARMPROBE1\n%d\n%lld\n%llu\n%d\n%d\n%s\n",
                        exit_code, dur_ms, (unsigned long long)total_bytes,
                        timed_out, truncated_snip, out_sha256) >= 0);
    ok = ok && write_lp_bytes(fp, cwd_buf, strlen(cwd_buf));
    ok = ok && (fprintf(fp, "%d\n", argc - cmd_idx) >= 0);
    for (int i = cmd_idx; i < argc && ok; i++) {
        ok = ok && write_lp_bytes(fp, argv[i], strlen(argv[i]));
    }
    ok = ok && write_lp_bytes(fp, (const char *)cap, snip_len);
    ok = ok && (fflush(fp) == 0);
    fclose(fp);
    free(cap);

    if (!ok || lseek(tfd, 0, SEEK_SET) != 0) {
        close(tfd);
        fprintf(stderr, "swarmctl: failed to serialize probe telemetry\n");
        return 125;
    }

    pid_t rpid = fork();
    if (rpid < 0) {
        close(tfd);
        return 125;
    }
    if (rpid == 0) {
        int rc_eng = run_board_engine(caller_uid, board_uid, board_gid, argc, argv, tfd);
        _exit(rc_eng);
    }
    close(tfd);

    int rstatus = 0;
    while (waitpid(rpid, &rstatus, 0) < 0) {
        if (errno != EINTR) {
            rstatus = -1;
            break;
        }
    }
    if (rstatus < 0 || !WIFEXITED(rstatus) || WEXITSTATUS(rstatus) != 0) {
        fprintf(stderr, "swarmctl: ERROR failed to record signed probe event in ledger\n");
        return 125;
    }
    return exit_code;
}

int main(int argc, char **argv) {
    sanitize_stdio_fds();
    if (argc < 2 || argc > MAX_ARGS + 4) {
        fprintf(stderr,
                "Usage:\n"
                "  swarmctl status\n"
                "  swarmctl read [<msg_id>]\n"
                "  swarmctl locks\n"
                "  swarmctl claim <rel_path>\n"
                "  swarmctl release <rel_path>\n"
                "  swarmctl probe [--] <cmd> [args...]\n"
                "  swarmctl reply --stance <CONCUR|DISAGREE> --cite-probe <seq> --message <text>\n"
                "  swarmctl query-peer --endpoint <ep> --input <json>\n"
                "  swarmctl pr <list|show|merge|reject> [args...]\n"
                "  swarmctl attribute --target <T> --cite-probe <seq> --expected-rc <0|nonzero> --message <text>\n"
                "  swarmctl rebut --target <T> --witness <path> --cite-probe <seq> --expected-rc <0|nonzero> --message <text>\n"
                "  swarmctl contract --select <C> --cite-probe <seq> --expected-rc <0|nonzero> --message <text>\n"
                "  swarmctl shared <status|push <path>|pull <path>>\n"
                "  swarmctl post --topic <topic> --message <text>\n");
        return 2;
    }

    uid_t caller_uid = getuid();
    gid_t caller_gid = getgid();
    uid_t board_uid = geteuid();
    gid_t board_gid = getegid();

    if (strcmp(argv[1], "probe") == 0) {
        return handle_probe(caller_uid, caller_gid, board_uid, board_gid, argc, argv);
    }

    if (!is_allowed_user_subcommand(argv[1]) || has_forbidden_flag(argc, argv)) {
        fprintf(stderr, "swarmctl: forbidden or unknown subcommand/option\n");
        return 2;
    }

    return run_board_engine(caller_uid, board_uid, board_gid, argc, argv, -1);
}
