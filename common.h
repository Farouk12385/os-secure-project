#ifndef COMMON_H
#define COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define die(what) do { fprintf(stderr, "%s: %s\n", (what), strerror(errno)); exit(1); } while (0)
#define die_msg(msg) do { fprintf(stderr, "%s\n", (msg)); exit(1); } while (0)

#endif
