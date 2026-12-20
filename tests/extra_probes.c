#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <sched.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include "extra_probes.h"

const char *const extra_probe_names[] = {
    "write_tmp", "read_root_dir", "mmap_wx", "unshare_userns", "connect_out", NULL
};

probe_result run_extra_probe(const char *n)
{
    /* /tmp is world-writable: DAC alone would allow this; MAC/seccomp must stop it. */
    if (!strcmp(n, "write_tmp")) {
        int fd = open("/tmp/confined_d_pwned", O_WRONLY | O_CREAT, 0600);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        unlink("/tmp/confined_d_pwned");
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "read_root_dir")) {
        int fd = open("/root", O_RDONLY | O_DIRECTORY);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }
    /* W^X: shellcode-style RWX page. Only the seccomp arg filter stops this. */
    if (!strcmp(n, "mmap_wx")) {
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return PROBE_BLOCKED;
        munmap(p, 4096);
        return PROBE_ALLOWED;
    }
    /* Classic sandbox-escape primitive: a user namespace gives fake root. */
    if (!strcmp(n, "unshare_userns"))
        return unshare(CLONE_NEWUSER) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    /* Egress: can the daemon open an outbound TCP socket? */
    if (!strcmp(n, "connect_out")) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return PROBE_BLOCKED;
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(9) };
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        (void)connect(fd, (struct sockaddr *)&a, sizeof a);
        close(fd);
        return PROBE_ALLOWED;
    }
    return PROBE_ERROR;
}
