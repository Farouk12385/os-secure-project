#ifndef EXTRA_PROBES_H
#define EXTRA_PROBES_H
#include "../probes.h"

/* Our own probes (course requires >= 3). Same contract as run_probe(). */
extern const char *const extra_probe_names[];   /* NULL-terminated */
probe_result run_extra_probe(const char *name);

#endif
