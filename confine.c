#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

/* AppArmor profile name (policy/usr.local.bin.confined_d). It has NO path
 * attachment on purpose: if it were attached to the binary it would apply at
 * exec time, while we are still root, and "deny capability" would then break
 * setgroups/setgid/setuid. We enter it by hand at step 8 instead. */
#define MAC_PROFILE "confined_d"

static int mac_fd = -1;   /* /proc/self/attr/... opened BEFORE seccomp */

/* ---------------------------------------------------------------- privdrop */

/* Empty the capability bounding set while we still have CAP_SETPCAP. */
static void drop_bounding_set(void)
{
    for (int cap = 0; prctl(PR_CAPBSET_READ, cap, 0, 0, 0) >= 0; cap++)
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) die("PR_CAPBSET_DROP");
}

static void drop_privileges(const char *user)
{
    if (geteuid() != 0) die_msg("must start as root to drop privileges");

    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;
    if (uid == 0 || gid == 0) die_msg("refusing to 'drop' to uid/gid 0");

    drop_bounding_set();

    /* Order: groups first (needs root), then gid (needs root), uid LAST.
     * After setuid() we are no longer root and could not do the other two. */
    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(gid) != 0)        die("setgid");
    if (setuid(uid) != 0)        die("setuid");

    /* Verify: real/effective/saved ids are all ours, no supplementary groups. */
    uid_t ru, eu, su; gid_t rg, eg, sg;
    if (getresuid(&ru, &eu, &su) != 0) die("getresuid");
    if (getresgid(&rg, &eg, &sg) != 0) die("getresgid");
    if (ru != uid || eu != uid || su != uid) die_msg("uid not fully dropped (saved id?)");
    if (rg != gid || eg != gid || sg != gid) die_msg("gid not fully dropped (saved id?)");
    if (getgroups(0, NULL) != 0)             die_msg("supplementary groups remain");

    /* Verify: it cannot be undone. */
    if (setuid(0) == 0 || setgid(0) == 0 || setresuid(0, 0, 0) == 0)
        die_msg("privilege drop is reversible");

    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) die("PR_SET_DUMPABLE");
}

/* ------------------------------------------------------------ NO_NEW_PRIVS */

static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("PR_SET_NO_NEW_PRIVS");
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) die_msg("NO_NEW_PRIVS not set");
}

/* ---------------------------------------------------------------- AppArmor */

/* Open the attr file now: after seccomp, openat() is forbidden. Newer kernels
 * have a per-LSM path, older ones only attr/current. */
static void mac_prepare(void)
{
    mac_fd = open("/proc/self/attr/apparmor/current", O_RDWR | O_CLOEXEC);
    if (mac_fd < 0)
        mac_fd = open("/proc/self/attr/current", O_RDWR | O_CLOEXEC);
    if (mac_fd < 0) die("open attr/current (is AppArmor enabled in the kernel?)");
}

/* ------------------------------------------------------------------ seccomp */

#define ALLOW(sc) do { \
    if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(sc), 0) < 0) \
        die_msg("seccomp_rule_add " #sc); } while (0)

/* ALLOW_ARGS(sc, nargs, SCMP_Ax(...), ...) */
#define ALLOW_ARGS(sc, ...) do { \
    if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(sc), __VA_ARGS__) < 0) \
        die_msg("seccomp_rule_add " #sc); } while (0)

static void install_seccomp(void)
{
    /* KILL_PROCESS: a forbidden syscall means the process is compromised or
     * buggy; fail closed and give the attacker no errno oracle to probe. */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    /* network I/O (new connections only via accept4 with exact flags) */
    ALLOW_ARGS(accept4, 1, SCMP_A3(SCMP_CMP_EQ, SOCK_NONBLOCK | SOCK_CLOEXEC));
    ALLOW(recvfrom);
    ALLOW(sendto);
    ALLOW(close);
#ifdef __NR_poll
    ALLOW(poll);
#else
    ALLOW(ppoll);
#endif

    /* write(): only stderr, plus the MAC attr fd (needed once, below) */
    ALLOW_ARGS(write, 1, SCMP_A0(SCMP_CMP_EQ, 2));
    if (mac_fd >= 0) {
        ALLOW_ARGS(write,  1, SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_fd));
        ALLOW_ARGS(pread64, 1, SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_fd));
    }

    /* memory: heap + anonymous maps, never executable (W^X) */
    ALLOW(brk);
    ALLOW(munmap);
    ALLOW_ARGS(mmap, 1, SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));

    /* time, signals, exit */
    ALLOW(clock_gettime);
    ALLOW(rt_sigreturn);
    ALLOW(restart_syscall);
    ALLOW(exit_group);

    if (seccomp_load(ctx) != 0) die("seccomp_load");
    seccomp_release(ctx);
}

/* ------------------------------------------------------------- MAC (step 8) */

static void enter_mac(void)
{
    static const char cmd[] = "changeprofile " MAC_PROFILE;
    if (write(mac_fd, cmd, sizeof cmd - 1) != (ssize_t)(sizeof cmd - 1))
        die("aa changeprofile (profile loaded? apparmor_parser -r policy/...)");

    char lab[256];
    ssize_t n = pread(mac_fd, lab, sizeof lab - 1, 0);
    if (n <= 0) die("read back AppArmor label");
    lab[n] = 0;
    if (strstr(lab, "unconfined") || strncmp(lab, MAC_PROFILE, strlen(MAC_PROFILE)) != 0)
        die_msg("still unconfined after changeprofile");
    close(mac_fd);
    mac_fd = -1;
}

void confine(const struct confine_opts *o)
{
    if (!o->no_privdrop) drop_privileges(o->user);   /* step 4-5 */
    set_no_new_privs();                              /* step 6   */
    if (!o->no_mac)     mac_prepare();               /* open before seccomp */
    if (!o->no_seccomp) install_seccomp();           /* step 7   */
    if (!o->no_mac)     enter_mac();                 /* step 8   */
}
