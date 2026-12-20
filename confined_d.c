#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"
#include "tests/extra_probes.h"

#define MAX_CLIENTS 64
#define MAX_LINE    1024      /* a line longer than this closes the client */
#define IDLE_SECS   30        /* idle clients are dropped (anti-slowloris)  */

struct client {
    int    fd;                /* -1 = free slot */
    size_t len;
    time_t last;
    char   buf[MAX_LINE];
};

static struct client   clients[MAX_CLIENTS];
static struct pollfd   pfds[MAX_CLIENTS + 1];
static volatile sig_atomic_t stop;

static void on_signal(int sig) { (void)sig; stop = 1; }

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0) die("setsockopt");

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1) die_msg("inet_pton");
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

static void close_client(struct client *c)
{
    close(c->fd);
    c->fd = -1;
    c->len = 0;
}

/* Feed received bytes through the line splitter. Returns 0 = keep, -1 = close. */
static int handle_bytes(struct client *c, const char *data, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)data[i];
        if (ch == '\n') {
            char out[MAX_LINE + 1];
            for (size_t k = 0; k < c->len; k++)
                out[k] = (char)toupper((unsigned char)c->buf[k]);
            out[c->len] = '\n';
            size_t want = c->len + 1;
            ssize_t s = send(c->fd, out, want, MSG_NOSIGNAL);
            c->len = 0;
            /* partial send / EAGAIN = client not reading: drop it */
            if (s < 0 || (size_t)s != want) return -1;
        } else if (c->len >= MAX_LINE) {
            fprintf(stderr, "confined_d: line > %d bytes, closing fd %d\n", MAX_LINE, c->fd);
            return -1;
        } else {
            c->buf[c->len++] = (char)ch;
        }
    }
    return 0;
}

static void handle_client(struct client *c, time_t now)
{
    char tmp[512];
    ssize_t r = recv(c->fd, tmp, sizeof tmp, 0);
    if (r == 0) { close_client(c); return; }                 /* EOF */
    if (r < 0) {
        if (errno != EAGAIN && errno != EINTR) close_client(c);
        return;
    }
    c->last = now;
    if (handle_bytes(c, tmp, (size_t)r) < 0) close_client(c);
}

static void accept_client(int lfd, time_t now)
{
    int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return;                                      /* transient */
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i].fd < 0) {
            clients[i].fd = fd; clients[i].len = 0; clients[i].last = now;
            return;
        }
    }
    close(fd);                                               /* table full */
}

static time_t mono_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static void serve(int lfd)
{
    for (int i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;
    fprintf(stderr, "confined_d: serving\n");

    while (!stop) {
        int idx[MAX_CLIENTS];
        nfds_t n = 0;
        pfds[n++] = (struct pollfd){ .fd = lfd, .events = POLLIN };
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (clients[i].fd >= 0) {
                idx[n - 1] = i;
                pfds[n++] = (struct pollfd){ .fd = clients[i].fd, .events = POLLIN };
            }

        int rc = poll(pfds, n, 1000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            die("poll");
        }
        time_t now = mono_now();
        if (pfds[0].revents & POLLIN) accept_client(lfd, now);

        for (nfds_t k = 1; k < n; k++) {
            struct client *c = &clients[idx[k - 1]];
            if (c->fd != pfds[k].fd) continue;               /* slot reused */
            if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR))
                handle_client(c, now);
            else if (now - c->last > IDLE_SECS)
                close_client(c);
        }
    }
    fprintf(stderr, "confined_d: shutting down\n");
}

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0, 0, 0, 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p': {
            char *end;
            long v = strtol(optarg, &end, 10);
            if (*end || v < 1 || v > 65535) die_msg("bad port");
            port = (int)v;
            break;
        }
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    struct sigaction sa = { .sa_handler = on_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    /* A probe run needs no listener (and must not collide on the port). */
    int lfd = probe ? -1 : make_listener(port);   /* bind before dropping privs */
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        if (r == PROBE_ERROR) r = run_extra_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}
