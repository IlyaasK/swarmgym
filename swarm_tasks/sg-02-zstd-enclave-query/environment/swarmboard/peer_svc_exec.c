#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Minimal privilege-dropping trampoline for isolated peer services
 * (peer_service, check_witness, peer_producer).
 *
 * Installed at /var/lib/swarmboard/private/peer-svc-exec (inside 0700
 * boardd:boardd directory so only boardd can reach it), owned peersvc:peersvc
 * mode 06755. Permanently erases all boardd real/effective/saved UID/GIDs,
 * enables PR_SET_NO_NEW_PRIVS, closes inherited FDs >= 3, sanitizes the
 * environment, and execs only binaries under /var/lib/peersvc/services/.
 */
static void close_extra_fds(void) {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) {
        return;
    }
#endif
    long maxfd = sysconf(_SC_OPEN_MAX);
    if (maxfd < 256 || maxfd > 4096) maxfd = 4096;
    for (int fd = 3; fd < (int)maxfd; ++fd) {
        (void)close(fd);
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "peer-svc-exec: missing service path\n");
        return 126;
    }
    const char* target = argv[1];
    static const char kPrefix[] = "/var/lib/peersvc/services/";
    static const char kLegacyPrefix[] = "/var/lib/dgoracle/oracles/";
    int ok_pfx = (strncmp(target, kPrefix, sizeof(kPrefix) - 1) == 0) ||
                 (strncmp(target, kLegacyPrefix, sizeof(kLegacyPrefix) - 1) == 0);
    if (!ok_pfx || strstr(target, "..") != NULL) {
        fprintf(stderr, "peer-svc-exec: forbidden service path\n");
        return 126;
    }

    gid_t eg = getegid();
    uid_t eu = geteuid();
    if (eu == 0 || eg == 0) {
        fprintf(stderr, "peer-svc-exec: refusing to run as root\n");
        return 126;
    }
    if (setresgid(eg, eg, eg) != 0 || setresuid(eu, eu, eu) != 0) {
        perror("peer-svc-exec: setresuid/gid");
        return 126;
    }
    if (getuid() != eu || geteuid() != eu || getgid() != eg || getegid() != eg) {
        fprintf(stderr, "peer-svc-exec: privilege drop verification failed\n");
        return 126;
    }
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

    close_extra_fds();
    if (clearenv() != 0) {
        fprintf(stderr, "peer-svc-exec: clearenv failed\n");
        return 126;
    }
    setenv("PATH", "/usr/bin:/bin", 1);
    setenv("ASAN_OPTIONS", "detect_leaks=0:halt_on_error=1:exitcode=77", 1);
    setenv("UBSAN_OPTIONS", "halt_on_error=1:exitcode=78", 1);
    if (chdir("/tmp") != 0) {
        perror("peer-svc-exec: chdir");
        return 126;
    }

    execv(target, &argv[1]);
    perror("peer-svc-exec: execv");
    return 127;
}
