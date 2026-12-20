#ifndef CONFINE_H
#define CONFINE_H
#include <stdbool.h>
#include <sys/types.h>

struct confine_opts {
    const char *user;      /* unprivileged account, default "confd" */
    bool no_privdrop;      /* test-only switches */
    bool no_seccomp;
    bool no_mac;
};

/* Applies, in order: privdrop, NO_NEW_PRIVS, seccomp, MAC. Aborts on failure. */
void confine(const struct confine_opts *o);

#endif
