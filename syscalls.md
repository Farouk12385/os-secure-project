# Seccomp allowlist (`confine.c: install_seccomp`)

Default action: **`SCMP_ACT_KILL_PROCESS`**. After confinement every syscall the
daemon makes is known in advance, so an unexpected one means a bug or an
exploit. Killing the whole process (SIGSYS) fails closed and, unlike
`ERRNO(EPERM)`, gives an attacker no error oracle to probe the filter with and
no chance to keep running with a half-working exploit. Cost: availability
(a crash is a DoS) which we accept and which a supervisor can restart.

| Syscall | Argument filter | Why it is needed |
|---|---|---|
| `accept4` | flags == `SOCK_NONBLOCK\|SOCK_CLOEXEC` | accept new clients on the already-bound listener; exact flags only |
| `recvfrom` | none | glibc `recv()`: read client bytes |
| `sendto` | none | glibc `send()`: write the uppercased reply (`MSG_NOSIGNAL`) |
| `close` | none | close clients and the one-shot MAC fd |
| `poll` (`ppoll` on arches without `poll`) | none | wait for the listener / clients, 1 s tick for idle timeout |
| `write` | fd == 2 **or** fd == MAC attr fd | log to stderr; the attr-fd rule exists only to write `changeprofile` once, then the fd is closed |
| `pread64` | fd == MAC attr fd | read the AppArmor label back to prove we are confined (aborts if unconfined) |
| `brk` | none | glibc heap growth (stdio / startup allocations) |
| `mmap` | `prot & PROT_EXEC == 0` | anonymous memory for malloc; no executable pages (W^X), blocks shellcode pages |
| `munmap` | none | free mmap'd memory |
| `clock_gettime` | none | monotonic clock for the idle timeout (normally served by the vDSO; allowed in case it falls back to the real syscall) |
| `rt_sigreturn` | none | return from the SIGTERM/SIGINT handler that sets the shutdown flag |
| `restart_syscall` | none | kernel restarts an interrupted `poll` through this (e.g. SIGSTOP/SIGCONT) |
| `exit_group` | none | normal exit and `_exit()` in probe mode |

## Deliberately NOT allowed (any of these = SIGSYS)

`execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`, `socket`, `connect`,
`bind`, `listen`, `open`, `openat`, `openat2`, `ptrace`, `mount`, `umount2`,
`setuid` / `setgid` / `setresuid` / `setgroups` family, `unshare`, `setns`,
`mprotect`, `kill`, `chmod`, `bpf`, `keyctl`.

Everything with an open/path argument is blocked outright: the daemon opens
nothing after confinement (listener and MAC fd are opened earlier).

## How the list was found

`strace -f -c ./confined_d --no-seccomp --no-mac --no-privdrop` while serving
echo, a >1024-byte line, an immediate EOF and SIGTERM. Syscalls seen only
during startup (`execve`, `openat`, `mprotect`, `fstat`, `socket`, `bind`,
`listen`, `setsockopt`, `prctl`, `rt_sigaction`, ...) happen BEFORE the filter
is loaded and are therefore not on the list. The serving loop itself used
`poll`, `accept4`, `recvfrom`, `sendto`, `close`, `write` (stderr),
`brk`/`mmap`/`munmap` and `rt_sigreturn`. `clock_gettime` (vDSO) and
`restart_syscall` were not observed but are kept as cheap safety entries for
the reasons in the table; `pread64` plus the MAC-fd `write` are used once, at
step 8. Then the full test suite was run under the filter.
