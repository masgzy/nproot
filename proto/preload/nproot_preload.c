/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * nproot_preload.c - LD_PRELOAD path-translation shim (no ptrace).
 *
 * Route-D prototype of nproot (see docs/BACKENDS.md): instead of
 * supervising the guest from outside with ptrace(2), the path
 * translation happens inside the guest process, triggered from
 * interposed libc entry points.  Zero context switches per syscall.
 *
 * How it works
 * ------------
 *
 *   - the launcher (nproot-lite) execs the guest through its own
 *     dynamic loader, with LD_PRELOAD pointed at this shim and
 *     NPROOT_ROOT pointing at the guest rootfs directory on the host;
 *   - every interposed entry point translates the guest absolute path
 *     "/foo" into "<rootfs>/foo" before calling the real function;
 *   - high-level entry points (opendir/fopen/scandir) are hooked too:
 *     their internal openat(2) calls do not go through the PLT, but
 *     they operate on the already-translated path we hand them, so
 *     directory listing and stdio work as well;
 *   - the NSS entry points (getpwnam/getpwuid/getgrgid/...) and the
 *     resolver entry points (getaddrinfo family) are hooked too:
 *     their libc-internal opens of /etc/passwd, /etc/group,
 *     /etc/resolv.conf, /etc/hosts and /etc/services never cross the
 *     PLT either, so on an Android host -- which has none of them --
 *     whoami failed with "unknown uid 0" and apt/apk died with DNS
 *     errors while nslookup (which parses resolv.conf itself, through
 *     the hooked fopen) kept working; these hooks parse the GUEST
 *     copies and speak DNS over UDP with a TCP fallback, musl-style;
 *   - mkstemp(3)/realpath(3)/tmpfile(3) generate names and open or
 *     stat them inside the libc, so they landed on the HOST path
 *     (apt's /var/lib/apt/lists/partial/xxx -> EACCES on Android);
 *     these hooks generate the names themselves against the
 *     translated paths;
 *   - the fake-root identity is a virtual-identity model like the
 *     ptrace backend's fake_id0 (src/extension/fake_id0/): setuid(2)
 *     family calls UPDATE the virtual ids under the permission rules
 *     of man 2 setuid, and get*(2) report them, so apt(8)'s
 *     DropPrivileges (drop to _apt, then VERIFY with getgid/getuid)
 *     succeeds; setgroups(2) is a no-op like in proot;
 *   - follow-style hooks additionally resolve guest-side symlink
 *     chains (applet/loader symlinks carry guest-absolute targets the
 *     host kernel cannot follow);
 *   - execve/execv/execvp resolve shebangs and PT_INTERP themselves
 *     and exec the guest loader so chained execs stay translated
 *     (with --argv0 on glibc, and busybox applet insertion on musl);
 *     ELFs whose interpreter belongs to ANOTHER libc family (bionic
 *     on Android, a host tool bound into the guest) are exec'd
 *     natively instead, like the ptrace backend does -- rerouting
 *     them used to end in guest-loader relocation errors;
 *   - Android's app seccomp allowlist delivers SIGSYS for syscalls
 *     it does not know (rseq, clone3, faccessat2, ...); the shim
 *     catches the trap and returns ENOSYS, which is what the
 *     allowlist means, so glibc guests boot instead of dying with
 *     "Unknown signal 31" at startup (the ptrace backend gets the
 *     same effect by absorbing the stop in the tracer).
 *
 * Design notes learned the hard way:
 *
 *   - RESOLUTION MUST BE LAZY.  glibc runs constructors in reverse
 *     link-map order, so other objects' constructors (libselinux!)
 *     may call our hooks BEFORE our constructor ran.  Every hook
 *     therefore calls init_real_all_once() first.
 *   - Export statx at GLIBC_2.28 via glibc.map: an unversioned hook
 *     previously broke relocation of BIND_NOW coreutils binaries.
 *   - the shim must be built against the same libc family as the
 *     guest (glibc shim for Debian/Ubuntu, musl shim for Alpine):
 *     `make libnproot-musl.so`.
 *
 * Environment: NPROOT_ROOT (required), NPROOT_LOADER (enables the
 * execve reroute), NPROOT_DEBUG (log translations to stderr),
 * NPROOT_BINDS (optional "host:guest;host:guest" binding table),
 * NPROOT_FAKEID0 (optional, emulate proot's -0 root identity).
 *
 * Host namespaces /proc, /dev and /sys are shared into the guest
 * (what proot's typical "-b /proc -b /dev -b /sys" achieves), so
 * tools like ps(1) and uname(1)-adjacent users of /proc work out of
 * the box; NPROOT_BINDS covers everything beyond that.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <dirent.h>
#include <errno.h>
#ifdef __GLIBC__
#include <execinfo.h>   /* backtrace() in fatal_sig_report; musl has none */
#endif
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <spawn.h>
#include <ucontext.h>
#include <unistd.h>

#include "linkat_fallback.h"

static ssize_t (*real_readlink)(const char *, char *, size_t);

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */

static const char *g_root;      /* NPROOT_ROOT, no trailing slash */
static size_t g_root_len;
static const char *g_loader;    /* NPROOT_LOADER or NULL */
static int g_debug;
static int g_guest_is_musl;     /* loader family, for the exec guard */
/* Set while the quiet census sweep runs: the ~700 probe children must
 * not flood stderr with one "seccomp trap" line each. */
static volatile int g_census_quiet;

/* Optional explicit bindings (NPROOT_BINDS), proot -b equivalent:
 * guest path prefixes rewritten to their host counterpart instead of
 * being rooted under g_root.  Longest prefix wins.  */
#define MAX_BINDS       64
struct g_bind {
        const char *host;
        size_t      host_len;
        const char *guest;
        size_t      guest_len;
};
static struct g_bind g_binds[MAX_BINDS];
static int g_nb_binds;

/* Emulate proot's -0 (fake root identity): identity syscalls report
 * 0, stat results are rewritten, EPERM from chmod/chown and EACCES
 * from read-only access() are reported as success.  See the hooks at
 * the bottom of this file.  */
static int g_fake_id0;

static void dbg(const char *fmt, ...)
{
        char buf[PATH_MAX + 128];
        va_list ap;

        if (!g_debug)
                return;
        va_start(ap, fmt);
        memcpy(buf, "[nproot] ", 9);
        vsnprintf(buf + 9, sizeof(buf) - 9, fmt, ap);
        va_end(ap);
        write(2, buf, strlen(buf));
}

/* basename without libgen's mutating dirname() family */
static const char *base_name_of(const char *path)
{
        const char *slash = strrchr(path, '/');
        return slash != NULL ? slash + 1 : path;
}

/* Does @path designate @prefix or something below it?  Component-wise:
 * "/proc/foo" matches "/proc", "/procfoo" does not.  */
static int top_prefix(const char *path, const char *prefix)
{
        size_t len = strlen(prefix);

        return strncmp(path, prefix, len) == 0 &&
               (path[len] == '/' || path[len] == '\0');
}

/* Host namespaces shared into the guest instead of being rooted into
 * the rootfs (see the file header).  */
static int is_passthrough(const char *path)
{
        return top_prefix(path, "/proc") || top_prefix(path, "/dev") ||
               top_prefix(path, "/sys");
}

/* Longest guest-prefix binding match, -1 when none.  */
static int find_bind(const char *path)
{
        int i, best = -1;

        for (i = 0; i < g_nb_binds; i++) {
                if (strncmp(path, g_binds[i].guest, g_binds[i].guest_len) != 0)
                        continue;
                if (path[g_binds[i].guest_len] != '/' &&
                    path[g_binds[i].guest_len] != '\0')
                        continue;
                if (best < 0 || g_binds[i].guest_len > g_binds[best].guest_len)
                        best = i;
        }
        return best;
}

/* Re-root a guest-absolute path (symlink target, shebang interpreter)
 * on the host: bindings first, then shared namespaces, then the rootfs
 * prefix.  */
static void reroot_guest_abs(char *buf, size_t bufsz, const char *target)
{
        int bind;

        if (is_passthrough(target)) {
                snprintf(buf, bufsz, "%s", target);
                return;
        }
        bind = find_bind(target);
        if (bind >= 0) {
                snprintf(buf, bufsz, "%s%s", g_binds[bind].host,
                         target + g_binds[bind].guest_len);
                return;
        }
        snprintf(buf, bufsz, "%s%s", g_root, target);
}

/* Translate a guest path into a host path.  Relative paths and paths
 * that are already inside the rootfs are returned untouched.  */
static const char *xlate(char *buf, size_t bufsz, const char *path)
{
        int bind;

        if (path == NULL || path[0] != '/')
                return path;
        if (g_root_len > 0 && strncmp(path, g_root, g_root_len) == 0 &&
            (path[g_root_len] == '/' || path[g_root_len] == '\0'))
                return path;    /* already translated (avoids loops) */
        if (is_passthrough(path))
                return path;
        bind = find_bind(path);
        if (bind >= 0) {
                snprintf(buf, bufsz, "%s%s", g_binds[bind].host,
                         path + g_binds[bind].guest_len);
                dbg("%s -> %s (bind)", path, buf);
                return buf;
        }
        snprintf(buf, bufsz, "%s%s", g_root, path);
        dbg("%s -> %s", path, buf);
        return buf;
}

/* Resolve guest symlinks on the host side.  The kernel resolves
 * symlink targets against the HOST root, so an applet symlink like
 * /bin/cat -> /bin/busybox (a guest-absolute target) would ENOENT.
 * Re-resolving the chain here with the interposed readlink (which
 * translates targets) fixes exec and open through such symlinks.  */
static int resolve_guest_links(char *hostpath, size_t sz)
{
        char target[PATH_MAX];
        int depth;

        for (depth = 0; depth < 8; depth++) {
                char dir[PATH_MAX], *slash;
                ssize_t r = real_readlink(hostpath, target, sizeof(target) - 1);
                if (r < 0)
                        return (errno == EINVAL) ? 0 : -1; /* not a link */
                target[r] = '\0';
                if (target[0] == '/') {
                        reroot_guest_abs(hostpath, sz, target);
                        continue;
                }
                /* relative target: join with the dirname */
                snprintf(dir, sizeof(dir), "%s", hostpath);
                slash = strrchr(dir, '/');
                if (slash == NULL)
                        return -1;
                *slash = '\0';
                snprintf(hostpath, sz, "%s/%s", dir, target);
        }
        return 0;
}

/* xlate() plus guest-side symlink resolution: for entry points whose
 * kernel counterpart follows symlinks.  Cheap: one readlink(2) that
 * returns EINVAL for regular files.
 *
 * xlate() returns either buf or the original pointer (relative,
 * passthrough and already-host paths are returned untouched), so this
 * wrapper copies the result into buf whenever xlate() did not, to
 * guarantee resolve_guest_links() operates on initialized memory.  */
static const char *xlate_follow(char *buf, size_t bufsz, const char *path)
{
        if (path == NULL || path[0] != '/')
                return path;
        if (is_passthrough(path))
                return path;    /* host path: kernel resolution is right */
        path = xlate(buf, bufsz, path);
        if (path != buf)
                snprintf(buf, bufsz, "%s", path);
        resolve_guest_links(buf, bufsz);
        return buf;
}

/* ------------------------------------------------------------------ */
/* real function pointers + lazy resolution                            */
/* ------------------------------------------------------------------ */

static int      (*real_open)(const char *, int, ...);
static int      (*real_openat)(int, const char *, int, ...);
static int      (*real_creat)(const char *, mode_t);
static int      (*real_stat)(const char *, struct stat *);
static int      (*real_statvfs)(const char *, struct statvfs *);
static int      (*real_statfs)(const char *, struct statfs *);
#ifdef __GLIBC__
static int      (*real_statvfs64)(const char *, struct statvfs64 *);
static int      (*real_statfs64)(const char *, struct statfs64 *);
#endif
static int      (*real_lstat)(const char *, struct stat *);
static int      (*real_fstatat)(int, const char *, struct stat *, int);
static int      (*real_access)(const char *, int);
static int      (*real_faccessat)(int, const char *, int, int);
static int      (*real_unlink)(const char *);
static int      (*real_unlinkat)(int, const char *, int);
static int      (*real_rmdir)(const char *);
static int      (*real_mkdir)(const char *, mode_t);
static int      (*real_mkdirat)(int, const char *, mode_t);
static int      (*real_chmod)(const char *, mode_t);
static int      (*real_fchmodat)(int, const char *, mode_t, int);
static int      (*real_chown)(const char *, uid_t, gid_t);
static int      (*real_lchown)(const char *, uid_t, gid_t);
static int      (*real_fchownat)(int, const char *, uid_t, gid_t, int);
static int      (*real_rename)(const char *, const char *);
static int      (*real_renameat)(int, const char *, int, const char *);
static int      (*real_symlink)(const char *, const char *);
static int      (*real_symlinkat)(const char *, int, const char *);
static int      (*real_link)(const char *, const char *);
static int      (*real_linkat)(int, const char *, int, const char *, int);
static ssize_t  (*real_readlink)(const char *, char *, size_t);
static ssize_t  (*real_readlinkat)(int, const char *, char *, size_t);
static int      (*real_truncate)(const char *, off_t);
static int      (*real_utimes)(const char *, const struct timeval *);
static int      (*real_utimensat)(int, const char *, const struct timespec *, int);
static int      (*real_mknod)(const char *, mode_t, dev_t);
static int      (*real_mknodat)(int, const char *, mode_t, dev_t);
static DIR      *(*real_opendir)(const char *);
static FILE     *(*real_fopen)(const char *, const char *);
static FILE     *(*real_freopen)(const char *, const char *, FILE *);
static int      (*real_scandir)(const char *, struct dirent ***,
                                int (*)(const struct dirent *),
                                int (*)(const struct dirent **,
                                        const struct dirent **));
static void     *(*real_dlopen)(const char *, int);
static char     *(*real_getcwd)(char *, size_t);
static int      (*real_chdir)(const char *);
struct statx;
static int      (*real_statx)(int, const char *, int, unsigned int,
                              struct statx *);
static int      (*real_execve)(const char *, char *const [], char *const []);
static int      (*real_execv)(const char *, char *const []);
static int      (*real_execvp)(const char *, char *const []);

/* identity family, hooked only when NPROOT_FAKEID0 is set */
static uid_t    (*real_getuid)(void);
static uid_t    (*real_geteuid)(void);
static gid_t    (*real_getgid)(void);
static gid_t    (*real_getegid)(void);
static int      (*real_setuid)(uid_t);
static int      (*real_setgid)(gid_t);
static int      (*real_seteuid)(uid_t);
static int      (*real_setegid)(gid_t);
static int      (*real_setreuid)(uid_t, uid_t);
static int      (*real_setregid)(gid_t, gid_t);
static int      (*real_setresuid)(uid_t, uid_t, uid_t);
static int      (*real_setresgid)(gid_t, gid_t, gid_t);
static int      (*real_getresuid)(uid_t *, uid_t *, uid_t *);
static int      (*real_getresgid)(gid_t *, gid_t *, gid_t *);
static int      (*real_setfsuid)(uid_t);
static int      (*real_setfsgid)(gid_t);
static int      (*real_getgroups)(int, gid_t *);
static int      (*real_fchmod)(int, mode_t);
static int      (*real_fchown)(int, uid_t, gid_t);

/* NSS + resolver family, delegated to the real libc when the rootfs
 * carries no corresponding file (host behavior) */
static struct passwd *(*real_getpwnam)(const char *);
static struct passwd *(*real_getpwuid)(uid_t);
static int      (*real_getpwnam_r)(const char *, struct passwd *,
                                   char *, size_t, struct passwd **);
static int      (*real_getpwuid_r)(uid_t, struct passwd *,
                                   char *, size_t, struct passwd **);
static struct passwd *(*real_getpwent)(void);
static void     (*real_setpwent)(void);
static void     (*real_endpwent)(void);
static struct group *(*real_getgrnam)(const char *);
static struct group *(*real_getgrgid)(gid_t);
static int      (*real_getgrnam_r)(const char *, struct group *,
                                   char *, size_t, struct group **);
static int      (*real_getgrgid_r)(gid_t, struct group *,
                                   char *, size_t, struct group **);
static struct group *(*real_getgrent)(void);
static void     (*real_setgrent)(void);
static void     (*real_endgrent)(void);
static struct spwd *(*real_getspnam)(const char *);
static int      (*real_getspnam_r)(const char *, struct spwd *,
                                   char *, size_t, struct spwd **);
static int      (*real_getgrouplist)(const char *, gid_t, gid_t *, int *);
static int      (*real_initgroups)(const char *, gid_t);
static int      (*real_getaddrinfo)(const char *, const char *,
                                    const struct addrinfo *,
                                    struct addrinfo **);
static void     (*real_freeaddrinfo)(struct addrinfo *);
static int      (*real_getnameinfo)(const struct sockaddr *, socklen_t,
                                    char *, socklen_t,
                                    char *, socklen_t, int);
static struct hostent *(*real_gethostbyname)(const char *);
static struct hostent *(*real_gethostbyname2)(const char *, int);
static struct hostent *(*real_gethostbyaddr)(const void *, socklen_t, int);
static int      (*real_setgroups)(size_t, const gid_t *);
static FILE     *(*real_fdopen)(int, const char *);
static char     *(*real_realpath)(const char *, char *);

/* 64-bit fcntl/stdio aliases exist on both libcs (musl declares the
 * plain _64 functions too); the struct stat64 variants are glibc-only. */
static int      (*real_open64)(const char *, int, ...);
static int      (*real_openat64)(int, const char *, int, ...);
static int      (*real_creat64)(const char *, mode_t);
static int      (*real_truncate64)(const char *, off_t);
static FILE     *(*real_fopen64)(const char *, const char *);
#ifdef __GLIBC__
static int      (*real_stat64)(const char *, struct stat64 *);
static int      (*real_lstat64)(const char *, struct stat64 *);
static int      (*real_fstatat64)(int, const char *, struct stat64 *, int);
static int      (*real_renameat2)(int, const char *, int, const char *, unsigned);
static int      (*real_faccessat2)(int, const char *, int, int);
#endif

/* process-creation family: glibc blocks ALL signals around the
 * internal clone(2) of fork/posix_spawn, and a seccomp trap delivered
 * in that window is force_sig()ed to SIG_DFL -- the guest dies with
 * signal 31 and the SIGSYS handler never logs anything.  Interposing
 * the entry points lets the debug log bracket the window, so a silent
 * death between "window enter" and "window exit" immediately narrows
 * the killer syscall to the fork/spawn internals. */
static pid_t    (*real_fork)(void);
static int      (*real_posix_spawn)(pid_t *, const char *,
                                const posix_spawn_file_actions_t *,
                                const posix_spawnattr_t *,
                                char *const [], char *const []);
static int      (*real_posix_spawnp)(pid_t *, const char *,
                                const posix_spawn_file_actions_t *,
                                const posix_spawnattr_t *,
                                char *const [], char *const []);
static int      (*real_sigprocmask)(int, const sigset_t *, sigset_t *);
static int      (*real_pthread_sigmask)(int, const sigset_t *,
                                        sigset_t *);
static long     (*real_syscall)(long, ...);

static void init_real_all(void)
{
        real_open = dlsym(RTLD_NEXT, "open");
        real_openat = dlsym(RTLD_NEXT, "openat");
        real_creat = dlsym(RTLD_NEXT, "creat");
        real_stat = dlsym(RTLD_NEXT, "stat");
        real_statvfs = dlsym(RTLD_NEXT, "statvfs");
        real_statfs = dlsym(RTLD_NEXT, "statfs");
#ifdef __GLIBC__
        real_statvfs64 = dlsym(RTLD_NEXT, "statvfs64");
        real_statfs64 = dlsym(RTLD_NEXT, "statfs64");
#endif
        real_lstat = dlsym(RTLD_NEXT, "lstat");
        real_fstatat = dlsym(RTLD_NEXT, "fstatat");
        real_access = dlsym(RTLD_NEXT, "access");
        real_faccessat = dlsym(RTLD_NEXT, "faccessat");
        real_unlink = dlsym(RTLD_NEXT, "unlink");
        real_unlinkat = dlsym(RTLD_NEXT, "unlinkat");
        real_rmdir = dlsym(RTLD_NEXT, "rmdir");
        real_mkdir = dlsym(RTLD_NEXT, "mkdir");
        real_mkdirat = dlsym(RTLD_NEXT, "mkdirat");
        real_chmod = dlsym(RTLD_NEXT, "chmod");
        real_fchmodat = dlsym(RTLD_NEXT, "fchmodat");
        real_chown = dlsym(RTLD_NEXT, "chown");
        real_lchown = dlsym(RTLD_NEXT, "lchown");
        real_fchownat = dlsym(RTLD_NEXT, "fchownat");
        real_rename = dlsym(RTLD_NEXT, "rename");
        real_renameat = dlsym(RTLD_NEXT, "renameat");
        real_symlink = dlsym(RTLD_NEXT, "symlink");
        real_symlinkat = dlsym(RTLD_NEXT, "symlinkat");
        real_link = dlsym(RTLD_NEXT, "link");
        real_linkat = dlsym(RTLD_NEXT, "linkat");
        real_readlink = dlsym(RTLD_NEXT, "readlink");
        real_readlinkat = dlsym(RTLD_NEXT, "readlinkat");
        real_truncate = dlsym(RTLD_NEXT, "truncate");
        real_utimes = dlsym(RTLD_NEXT, "utimes");
        real_utimensat = dlsym(RTLD_NEXT, "utimensat");
        real_mknod = dlsym(RTLD_NEXT, "mknod");
        real_mknodat = dlsym(RTLD_NEXT, "mknodat");
        real_opendir = dlsym(RTLD_NEXT, "opendir");
        real_fopen = dlsym(RTLD_NEXT, "fopen");
        real_freopen = dlsym(RTLD_NEXT, "freopen");
        real_scandir = dlsym(RTLD_NEXT, "scandir");
        real_dlopen = dlsym(RTLD_NEXT, "dlopen");
        real_getcwd = dlsym(RTLD_NEXT, "getcwd");
        real_chdir = dlsym(RTLD_NEXT, "chdir");
        real_statx = dlsym(RTLD_NEXT, "statx");
        real_execve = dlsym(RTLD_NEXT, "execve");
        real_execv = dlsym(RTLD_NEXT, "execv");
        real_execvp = dlsym(RTLD_NEXT, "execvp");
        real_getuid = dlsym(RTLD_NEXT, "getuid");
        real_geteuid = dlsym(RTLD_NEXT, "geteuid");
        real_getgid = dlsym(RTLD_NEXT, "getgid");
        real_getegid = dlsym(RTLD_NEXT, "getegid");
        real_setuid = dlsym(RTLD_NEXT, "setuid");
        real_setgid = dlsym(RTLD_NEXT, "setgid");
        real_seteuid = dlsym(RTLD_NEXT, "seteuid");
        real_setegid = dlsym(RTLD_NEXT, "setegid");
        real_setreuid = dlsym(RTLD_NEXT, "setreuid");
        real_setregid = dlsym(RTLD_NEXT, "setregid");
        real_setresuid = dlsym(RTLD_NEXT, "setresuid");
        real_setresgid = dlsym(RTLD_NEXT, "setresgid");
        real_getresuid = dlsym(RTLD_NEXT, "getresuid");
        real_getresgid = dlsym(RTLD_NEXT, "getresgid");
        real_setfsuid = dlsym(RTLD_NEXT, "setfsuid");
        real_setfsgid = dlsym(RTLD_NEXT, "setfsgid");
        real_getgroups = dlsym(RTLD_NEXT, "getgroups");
        real_fchmod = dlsym(RTLD_NEXT, "fchmod");
        real_fchown = dlsym(RTLD_NEXT, "fchown");
        real_getpwnam = dlsym(RTLD_NEXT, "getpwnam");
        real_getpwuid = dlsym(RTLD_NEXT, "getpwuid");
        real_getpwnam_r = dlsym(RTLD_NEXT, "getpwnam_r");
        real_getpwuid_r = dlsym(RTLD_NEXT, "getpwuid_r");
        real_getpwent = dlsym(RTLD_NEXT, "getpwent");
        real_setpwent = dlsym(RTLD_NEXT, "setpwent");
        real_endpwent = dlsym(RTLD_NEXT, "endpwent");
        real_getgrnam = dlsym(RTLD_NEXT, "getgrnam");
        real_getgrgid = dlsym(RTLD_NEXT, "getgrgid");
        real_getgrnam_r = dlsym(RTLD_NEXT, "getgrnam_r");
        real_getgrgid_r = dlsym(RTLD_NEXT, "getgrgid_r");
        real_getgrent = dlsym(RTLD_NEXT, "getgrent");
        real_setgrent = dlsym(RTLD_NEXT, "setgrent");
        real_endgrent = dlsym(RTLD_NEXT, "endgrent");
        real_getspnam = dlsym(RTLD_NEXT, "getspnam");
        real_getspnam_r = dlsym(RTLD_NEXT, "getspnam_r");
        real_getgrouplist = dlsym(RTLD_NEXT, "getgrouplist");
        real_initgroups = dlsym(RTLD_NEXT, "initgroups");
        real_getaddrinfo = dlsym(RTLD_NEXT, "getaddrinfo");
        real_freeaddrinfo = dlsym(RTLD_NEXT, "freeaddrinfo");
        real_getnameinfo = dlsym(RTLD_NEXT, "getnameinfo");
        real_gethostbyname = dlsym(RTLD_NEXT, "gethostbyname");
        real_gethostbyname2 = dlsym(RTLD_NEXT, "gethostbyname2");
        real_gethostbyaddr = dlsym(RTLD_NEXT, "gethostbyaddr");
        real_setgroups = dlsym(RTLD_NEXT, "setgroups");
        real_fdopen = dlsym(RTLD_NEXT, "fdopen");
        real_realpath = dlsym(RTLD_NEXT, "realpath");
        real_open64 = dlsym(RTLD_NEXT, "open64");
        real_openat64 = dlsym(RTLD_NEXT, "openat64");
        real_creat64 = dlsym(RTLD_NEXT, "creat64");
        real_truncate64 = dlsym(RTLD_NEXT, "truncate64");
        real_fopen64 = dlsym(RTLD_NEXT, "fopen64");
#ifdef __GLIBC__
        real_stat64 = dlsym(RTLD_NEXT, "stat64");
        real_lstat64 = dlsym(RTLD_NEXT, "lstat64");
        real_fstatat64 = dlsym(RTLD_NEXT, "fstatat64");
        real_renameat2 = dlsym(RTLD_NEXT, "renameat2");
        real_faccessat2 = dlsym(RTLD_NEXT, "faccessat2");
#endif
        real_fork = dlsym(RTLD_NEXT, "fork");
        real_posix_spawn = dlsym(RTLD_NEXT, "posix_spawn");
        real_posix_spawnp = dlsym(RTLD_NEXT, "posix_spawnp");
        real_sigprocmask = dlsym(RTLD_NEXT, "sigprocmask");
        real_pthread_sigmask = dlsym(RTLD_NEXT, "pthread_sigmask");
        real_syscall = dlsym(RTLD_NEXT, "syscall");
}

/* ------------------------------------------------------------------ */
/* Android seccomp guard: SIGSYS -> -ENOSYS                            */
/* ------------------------------------------------------------------ */

/* The app seccomp filter Android installs in every Termux process
 * (zygote, see bionic libc/seccomp/seccomp_policy.cpp) answers
 * syscalls missing from its allowlist with SECCOMP_RET_TRAP, and the
 * kernel turns that into SIGSYS, whose default action kills the
 * process -- Termux shows this as "Unknown signal 31".  Modern glibc
 * probes such syscalls on its own:
 *
 *   rseq(2)         libc init of every glibc >= 2.35 binary (Debian
 *                   12+, Ubuntu 22.04+): dies before main();
 *   set_robust_list(2)  reported on Android 15 policies;
 *   clone3(2)       pthread_create/posix_spawn, glibc >= 2.34;
 *   faccessat2(2)   glibc >= 2.33; close_range(2), openat2(2), ...
 *
 * musl (Alpine) never issues any of them, which is exactly why musl
 * guests kept working under this shim while glibc guests died on
 * launch.  nproot's launcher additionally exports
 * GLIBC_TUNABLES=glibc.pthread.rseq=0 so the rseq probe is skipped
 * altogether; this handler is the second line of defense and covers
 * everything else.
 *
 * LIMITATION of the handler: the kernel delivers a seccomp trap with
 * force_sig(), which RESETS the disposition to SIG_DFL when the
 * signal is currently blocked -- and glibc blocks all signals around
 * pthread_create/posix_spawn.  clone3(2) from inside pthread_create
 * therefore kills the process no matter what handlers are installed
 * (verified experimentally: a raw clone3 is emulated fine, the very
 * same syscall from pthread_create is not).  The third line of
 * defense below patches the guest libc's clone3 to return -ENOSYS
 * right away, which glibc's internal callers treat exactly like an
 * old kernel: pthread_create/posix_spawn fall back to clone(2).
 *
 * A seccomp trap does NOT run the syscall: the kernel rolls the
 * registers back and delivers SIGSYS with the frame pointing after
 * the skipped instruction.  The handler can therefore emulate any
 * return value; -ENOSYS is the one every glibc probe site treats as
 * "kernel too old, take the fallback path" (clone3 -> clone,
 * faccessat2 -> faccessat, close_range -> loop, rseq -> none), which
 * is strictly better than dying.  Where no filter traps anything the
 * handler never fires, so desktop Linux runs are unaffected.  */
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

/* --- libc-independent SIGSYS guard installation ---------------------
 * The same shim .so can be preloaded into musl (its own build), glibc
 * (the guest) and bionic (a standalone census on a Termux host)
 * processes, and their `struct sigaction` layouts disagree: bionic's
 * sigset_t is one machine word while musl's and glibc's span 128
 * bytes, so a struct compiled against one libc is misread by another
 * libc's sigaction() -- bionic would silently install a plain handler
 * where SA_SIGINFO was requested.  Go straight to the kernel ABI
 * instead: the rt_sigaction syscall with the kernel's own struct and
 * sigsetsize = 8.  The restorer is ours too, so no libc trampoline is
 * assumed; SA_RESTORER (0x04000000) is required by x86_64 and honored
 * by arm64. */
/* The restorer MUST be naked: after the handler returns, the kernel
 * expects RSP/SP to point at the signal frame it laid down, so the
 * stub must not have a frame of its own -- a compiled function's
 * prologue would shift SP and rt_sigreturn would restore from garbage
 * (observed as a SIGSEGV right after the first handled TRAP).
 * Top-level inline asm gives exactly the two instructions. */
#if defined(__x86_64__)
__asm__(
        ".text\n"
        ".globl nproot_sigreturn_stub\n"
        "nproot_sigreturn_stub:\n"
        "\tmov $15, %eax\n"              /* rt_sigreturn */
        "\tsyscall\n"
);
#elif defined(__aarch64__)
__asm__(
        ".text\n"
        ".globl nproot_sigreturn_stub\n"
        "nproot_sigreturn_stub:\n"
        "\tmov x8, #139\n"               /* rt_sigreturn */
        "\tsvc #0\n"
);
#endif

extern void nproot_sigreturn_stub(void);

#ifndef SYS_rt_sigaction
#if defined(__x86_64__)
#define SYS_rt_sigaction 13
#elif defined(__aarch64__)
#define SYS_rt_sigaction 134
#endif
#endif

#define KSA_SIGINFO  4ul
#define KSA_RESTORER 0x04000000ul
/* SA_NODEFER: while the emulate handler runs, SIGSYS must stay
 * DELIVERABLE.  Without it the kernel blocks SIGSYS for the handler's
 * duration, and a blocked syscall issued from within the handler (a
 * nested trap) is force_sig()ed with SIGSYS blocked -- the handler is
 * reset to SIG_DFL and the process dies on the spot with no log.  The
 * handler only touches the ucontext and does one raw write, so
 * re-entry is safe. */
#define KSA_NODEFER  0x40000000ul

#ifndef NPROOT_BUILD_ID
#define NPROOT_BUILD_ID ""
#endif

static int ksigaction(int nr, void *handler, unsigned long flags)
{
        struct {
                void *handler;
                unsigned long flags;
                void (*restorer)(void);
                unsigned long mask;
        } sa;
        long r;

        memset(&sa, 0, sizeof(sa));
        sa.handler = handler;
        sa.flags = flags | KSA_RESTORER;
#if defined(__x86_64__) || defined(__aarch64__)
        sa.restorer = nproot_sigreturn_stub;
#endif
        r = syscall(SYS_rt_sigaction, nr, &sa, NULL,
                    sizeof(unsigned long));
        return r < 0 ? (int)r : 0;
}

static void nproot_unblock_sigsys(void);

/* Fatal-signal reporter: a death by SIGILL(4)/SIGFPE(8)/SIGBUS(7)/
 * SIGSEGV(11) used to leave NOTHING on the terminal -- the launcher
 * only saw "signal 7, exit 135" (the musl container crash on the
 * device).  Print one line with the faulting ip + address, then
 * restore the default disposition and re-raise so the exit status
 * and core dump stay exactly what the kernel would have produced.
 * A guest that installs its own handler later simply overwrites
 * ours, and fork/exec children inherit it harmlessly. */
static void fatal_sig_report(int sig, siginfo_t *si, void *uctx)
{
        char b[128];
        uintptr_t pc = 0;
        int n;
        struct sigaction dfl;

#if defined(__aarch64__)
        pc = (uintptr_t)((ucontext_t *)uctx)->uc_mcontext.pc;
#elif defined(__x86_64__)
        pc = (uintptr_t)((ucontext_t *)uctx)->uc_mcontext.gregs[REG_RIP];
#endif
        n = snprintf(b, sizeof(b),
                     "[nproot] fatal signal %d at ip=%p addr=%p "
                     "(si_code=%d) -- include this line in any report\n",
                     sig, (void *)pc, si->si_addr, si->si_code);
        if (n > 0) {
                ssize_t ig = write(2, b, (size_t)n);

                (void)ig;
        }
#ifdef __GLIBC__
        {
                /* best-effort symbolized backtrace right after the one
                 * line: address-only when the guest carries no symbol
                 * table, function names when it does */
                void *frames[24];
                int nf = backtrace(frames, 24);

                backtrace_symbols_fd(frames, nf, 2);
        }
#endif
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigaction(sig, &dfl, NULL);
        raise(sig);
}

static void seccomp_sigsys_emulate(int signum, siginfo_t *si, void *uctx)
{
        ucontext_t *uc = uctx;
        /* The first trap is logged even without NPROOT_DEBUG: on a
         * device whose filter deviates from the AOSP policy the last
         * line before a death is the single most useful diagnostic,
         * and one short write costs nothing. */
        static volatile int first_trap = 1;

        (void)signum;
        if (si == NULL || si->si_code != SYS_SECCOMP || uc == NULL)
                return;         /* not a seccomp trap: stay out of it */

        if (!g_census_quiet && (g_debug || first_trap)) {
                /* async-signal-safe enough: no libc calls, raw write.
                 * Digits are collected low-order first into a scratch
                 * and copied back high-order first -- printing them in
                 * collection order shows 224 as "422" (observed on a
                 * device build and wildly misleading). */
                char buf[48] = "[nproot] seccomp trap nr=";
                char scratch[12];
                int nr = si->si_syscall, p = 25, s = 0;
                unsigned un = (unsigned)(nr < 0 ? -nr : nr);

                first_trap = 0;
                if (nr < 0)
                        buf[p++] = '-';
                do {
                        scratch[s++] = (char)('0' + un % 10);
                        un /= 10;
                } while (un > 0 && s < (int)sizeof(scratch));
                while (s > 0)
                        buf[p++] = scratch[--s];
                if (g_debug)
                        memcpy(buf + p, " -> ENOSYS\n", 11);
                else
                        memcpy(buf + p, "\n", 2);
                write(2, buf, p + (g_debug ? 11 : 1));
        }

#if defined(__aarch64__)
        uc->uc_mcontext.regs[0] = (unsigned long)-ENOSYS;
#elif defined(__x86_64__)
        {
#ifndef REG_RAX
#define REG_RAX 13
#endif
                uc->uc_mcontext.gregs[REG_RAX] = (greg_t)-ENOSYS;
        }
#endif
        /* Other architectures: leave the frame alone; the default
         * action applies as it would without the guard.  */
}

/* Third line of defense: make the guest libc's dangerous syscalls
 * issue ENOSYS without running them.  glibc's pthread_create and
 * posix_spawn call clone3 with every signal blocked (see the handler
 * limitation above), so no handler can save that path; a patch can.
 * With -ENOSYS all internal callers take their "kernel too old, use
 * the fallback path" branch, which is all we need.
 *
 * The clone3 treatment stays the only default member of the danger
 * list: instruction-pattern patches are one false match away from
 * corrupting a random libc function (an looser "patch all matches"
 * rule was tried for faccessat2/close_range and shot the threaded
 * guest down on brand-new glibcs), so nothing joins the list without
 * device evidence from the census below. */
#ifdef NPROOT_PATCH_SYSCALLS
#include <link.h>

struct sc_patch {
        const char *name;
        const void *pat;
        size_t pat_len;
        const void *rep;
        size_t rep_len;
        int max_hits;       /* refuse the patch above this count */
};

/* Emulate only the syscall. Returning here skips libc's conversion of
 * -ENOSYS to -1 and errno, so pthread_create can report success without
 * starting a thread instead of falling back to clone. */
#if defined(__x86_64__)
/* mov eax, 435 ; syscall */
static const unsigned char pat_clone3[] =
        { 0xB8, 0xB3, 0x01, 0x00, 0x00, 0x0F, 0x05 };
/* mov rax, -ENOSYS (sign-extend imm32 for the 64-bit error check) */
static const unsigned char rep_enosys[] =
        { 0x48, 0xC7, 0xC0, 0xDA, 0xFF, 0xFF, 0xFF };
static const struct sc_patch sc_patches[] = {
        { "clone3", pat_clone3, sizeof(pat_clone3),
          rep_enosys, sizeof(rep_enosys), 1 },
};
#elif defined(__aarch64__)
/* movz x8, #435 ; svc #0 -- the width hand-written asm stubs use
 * (clone3 lives in glibc's own .S files). */
static const unsigned int pat_clone3_x8[] =
        { 0xD2803668u, 0xD4000001u };   /* 435 */
/* movn x0, #0x25 (= ~37 = -ENOSYS) ; nop */
static const unsigned int rep_enosys[] = { 0x928004A0u, 0xD503201Fu };
static const struct sc_patch sc_patches[] = {
        { "clone3(x8)", pat_clone3_x8, sizeof(pat_clone3_x8),
          rep_enosys, sizeof(rep_enosys), 1 },
};
#else
static const struct sc_patch sc_patches[1];
#define N_SC_PATCHES 0
#endif

#ifndef N_SC_PATCHES
#define N_SC_PATCHES (int)(sizeof(sc_patches) / sizeof(sc_patches[0]))
#endif

static int patch_one_range(uintptr_t start, uintptr_t end,
                           const struct sc_patch *sp)
{
        const unsigned char *p, *base = (const unsigned char *)start;
        const unsigned char *stop = (const unsigned char *)end;
        uintptr_t hits[16];
        int count = 0, i;
        size_t pg;

        if (stop < base || (size_t)(stop - base) < sp->pat_len)
                return 0;
        for (p = base; p + sp->pat_len <= stop; p++) {
                if (memcmp(p, sp->pat, sp->pat_len) == 0 &&
                    count < (int)(sizeof(hits) / sizeof(hits[0])))
                        hits[count++] = (uintptr_t)p;
        }
        if (count == 0) {
                dbg("%s patch: pattern not found", sp->name);
                return 0;
        }
        if (count > sp->max_hits) {
                dbg("%s patch: pattern matched %d times, leaving the"
                    " libc alone", sp->name, count);
                return 0;
        }

        pg = (size_t)sysconf(_SC_PAGESIZE);
        for (i = 0; i < count; i++) {
                uintptr_t page = hits[i] & ~((uintptr_t)pg - 1);
                uintptr_t endp = (hits[i] + sp->rep_len + pg - 1) &
                                 ~((uintptr_t)pg - 1);

                if (mprotect((void *)page, endp - page,
                             PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
                        dbg("%s patch: mprotect failed: %d", sp->name,
                            errno);
                        return 0;
                }
                memcpy((void *)hits[i], sp->rep, sp->rep_len);
                __builtin___clear_cache((char *)hits[i],
                                        (char *)hits[i] + sp->rep_len);
                mprotect((void *)page, endp - page, PROT_READ | PROT_EXEC);
        }
        dbg("%s patched to ENOSYS at %p (x%d)", sp->name,
            (void *)hits[0], count);
        return 0;
}

static int phdr_callback(struct dl_phdr_info *info, size_t size, void *data)
{
        int i, j, done = 0;

        (void)size;
        (void)data;
        /* the executable itself ("") and the loader are not the guest
         * libc; match by name so a chrooted libc.so is found too */
        if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0')
                return 0;
        if (strstr(info->dlpi_name, "libc.so") == NULL)
                return 0;
        for (i = 0; i < info->dlpi_phnum && !done; i++) {
                const ElfW(Phdr) *ph = &info->dlpi_phdr[i];

                if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X))
                        continue;
                for (j = 0; j < N_SC_PATCHES; j++)
                        patch_one_range(info->dlpi_addr + ph->p_vaddr,
                                        info->dlpi_addr + ph->p_vaddr +
                                        ph->p_memsz, &sc_patches[j]);
                done = 1;
        }
        return 0;
}

static void patch_dangerous_syscalls(void)
{
        dl_iterate_phdr(phdr_callback, NULL);
}
#endif

/* ------------------------------------------------------------------ */
/* Device seccomp census: which syscalls does THIS kernel's app        */
/* filter actually block, and can our guard save them?                 */
/* ------------------------------------------------------------------ */

/* NEVER use the libc's fork() for census or shield work: glibc and
 * bionic block every signal -- SIGSYS included -- around the clone
 * inside fork()/posix_spawn, and a seccomp trap issued in that window
 * makes the kernel reset the SIGSYS disposition to SIG_DFL via
 * force_sig() (the guard limitation documented above), killing the
 * process with no handler run and no log.  A raw clone(SIGCHLD) is a
 * plain COW fork with no atfork machinery and no signal-mask games,
 * and it is the one process-creation syscall the zygote policy is
 * guaranteed to allow (Termux itself could not spawn shells without
 * it). */
#ifndef NPROOT_SYS_CLONE
#if defined(__x86_64__)
#define NPROOT_SYS_CLONE 56
#elif defined(__aarch64__)
#define NPROOT_SYS_CLONE 220
#endif
#endif
#ifndef NPROOT_SYS_OPENAT
#if defined(__x86_64__)
#define NPROOT_SYS_OPENAT 257
#elif defined(__aarch64__)
#define NPROOT_SYS_OPENAT 56
#endif
#endif
#ifndef NPROOT_SYS_GETPID
#if defined(__x86_64__)
#define NPROOT_SYS_GETPID 39
#elif defined(__aarch64__)
#define NPROOT_SYS_GETPID 172
#endif
#endif
#ifndef NPROOT_SYS_UNLINK
#if defined(__x86_64__)
#define NPROOT_SYS_UNLINK 87
#elif defined(__aarch64__)
#define NPROOT_SYS_UNLINK 35
#endif
#endif
#ifndef NPROOT_SYS_READ
#if defined(__x86_64__)
#define NPROOT_SYS_READ 0
#elif defined(__aarch64__)
#define NPROOT_SYS_READ 63
#endif
#endif
#ifndef NPROOT_SYS_CLOSE
#if defined(__x86_64__)
#define NPROOT_SYS_CLOSE 3
#elif defined(__aarch64__)
#define NPROOT_SYS_CLOSE 57
#endif
#endif
#ifndef NPROOT_SYS_RENAMEAT
#if defined(__x86_64__)
#define NPROOT_SYS_RENAMEAT 264
#elif defined(__aarch64__)
#define NPROOT_SYS_RENAMEAT 38
#endif
#endif
#ifndef NPROOT_SYS_UNLINKAT
#if defined(__x86_64__)
#define NPROOT_SYS_UNLINKAT 263
#elif defined(__aarch64__)
#define NPROOT_SYS_UNLINKAT 35
#endif
#endif
#ifndef NPROOT_SYS_PIPE2
#if defined(__x86_64__)
#define NPROOT_SYS_PIPE2 293
#elif defined(__aarch64__)
#define NPROOT_SYS_PIPE2 59
#endif
#endif
#ifndef NPROOT_SYS_PROCESS_VM_READV
#if defined(__x86_64__)
#define NPROOT_SYS_PROCESS_VM_READV 310
#elif defined(__aarch64__)
#define NPROOT_SYS_PROCESS_VM_READV 270
#endif
#endif

/* The census runs inside processes whose filter traps exotic syscalls
 * (observed on Android 15 x86_64: the legacy pipe(2), nr 22, is
 * TRAP-class while bionic's pipe2(2), nr 293, is allowlisted -- musl
 * and python die on it).  Every syscall the census itself needs must
 * therefore be one bionic itself uses. */
static int nproot_pipe2(int *fds)
{
        return (int)syscall(NPROOT_SYS_PIPE2, fds, 0UL);
}

/* 0 in the child, pid in the parent, -1 on error. */
static long nproot_raw_fork(void)
{
        return syscall(NPROOT_SYS_CLONE, (unsigned long)SIGCHLD,
                       0UL, 0UL, 0UL, 0UL, 0UL);
}

/* Fork a probe child that issues syscall @nr with zeroed arguments.
 * The child is strictly disposable: zeroed arguments make every
 * known syscall fail with EFAULT/EINVAL/EPERM, privileged ones are
 * denied to the app uid anyway, and a hang (pause/select/...) is cut
 * short by the alarm and the bounded wait below.  Returns:
 * 0 survived, 1 died of SIGSYS, 2 died of something else,
 * 3 timed out, -1 fork/wait error.  With @guarded the inherited
 * SIGSYS handler stays armed (a TRAP-emulating filter is survived);
 * with !guarded the disposition is reset to SIG_DFL first (a raw
 * TRAP filter kills the probe). */
static int census_probe_one(long nr, int guarded)
{
        long pid = nproot_raw_fork();
        int status = 0, spins;

        if (pid < 0)
                return -1;
        if (pid == 0) {
                alarm(2);
                if (!guarded)
                        /* SIG_DFL via the kernel ABI: a struct built
                         * against musl would be misread by bionic. */
                        ksigaction(SIGSYS, NULL, 0);
                syscall(nr, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL);
                _exit(0);
        }
        for (spins = 0; ; spins++) {
                pid_t r = waitpid((pid_t)pid, &status, WNOHANG);

                if (r == (pid_t)pid)
                        break;
                if (r < 0)
                        return -1;
                /* most probes finish within microseconds: a fast
                 * short spin first, then the 20 ms pace up to ~0.5 s */
                if (spins < 40)
                        usleep(200);
                else if (spins > 65) {
                        kill((pid_t)pid, SIGKILL);
                        waitpid((pid_t)pid, &status, 0);
                        return 3;
                } else
                        usleep(20000);
        }
        if (WIFSIGNALED(status))
                return WTERMSIG(status) == SIGSYS ? 1 : 2;
        return 0;
}

/* The whole sweep (700+ probes) runs inside a disposable sweep child
 * that streams each classification to the parent through a pipe:
 * <int32 nr> <int32 class>, class 1 = deadly (survived nothing, not
 * even the guard), 2 = TRAP-blocked (survived guarded, died bare),
 * nr -1 = clean end.  If the sweep child is itself killed by a
 * SIGSYS the guard cannot see, the parent restarts it after the last
 * classified number -- the census therefore always finishes, and the
 * restart messages pinpoint any parent-context death for free. */
static void census_sweep_child(int out, int start, int nr_max)
{
        int nr;

        for (nr = start; nr <= nr_max; nr++) {
                int r = census_probe_one(nr, 1);
                int rec[2], cls = 0;

                if (r == 1)
                        cls = 1;
                else if (r == 0 && census_probe_one(nr, 0) == 1)
                        cls = 2;
                if (cls == 0)
                        continue;
                if (g_debug) {
                        char b[64];
                        int n = snprintf(b, sizeof(b),
                                         cls == 1 ?
                                         "[nproot] census: KILL nr=%d\n" :
                                         "[nproot] census: TRAP nr=%d\n",
                                         nr);
                        ssize_t ignored = write(2, b, (size_t)n);

                        (void)ignored;
                }
                rec[0] = nr;
                rec[1] = cls;
                if (write(out, rec, sizeof(rec)) != sizeof(rec))
                        _exit(2);
        }
        {
                int rec[2] = { -1, 0 };

                if (write(out, rec, sizeof(rec)) != sizeof(rec))
                        _exit(2);
        }
        _exit(0);
}

/* 0 = clean full sweep, 1 = partial (sweep child kept dying), -1 on
 * pipe/clone failure.  blocked[] receives every blocked number
 * (deadly ones included -- the shield pre-empts both classes). */
static int census_sweep(int *blocked, int blocked_max, int *p_nb,
                        int *deadly, int deadly_max, int *p_nd,
                        int nr_max)
{
        int start = 0, restarts = 0, nb = 0, nd = 0, rc = 0;

        *p_nb = 0;
        *p_nd = 0;
        while (start <= nr_max) {
                int pfd[2], rec[2], status = 0, clean = 0, last = start - 1;
                long pid;

                if (nproot_pipe2(pfd) != 0)
                        return -1;
                pid = nproot_raw_fork();
                if (pid < 0) {
                        close(pfd[0]);
                        close(pfd[1]);
                        return -1;
                }
                if (pid == 0) {
                        close(pfd[0]);
                        census_sweep_child(pfd[1], start, nr_max);
                }
                close(pfd[1]);
                {
                        unsigned char acc[sizeof(rec)];
                        size_t have = 0;

                        for (;;) {
                                ssize_t n = read(pfd[0], acc + have,
                                                 sizeof(acc) - have);

                                if (n <= 0)
                                        break;
                                have += (size_t)n;
                                if (have < sizeof(acc))
                                        continue;
                                have = 0;
                                memcpy(rec, acc, sizeof(rec));
                                if (rec[0] < 0) {
                                        clean = 1;
                                        break;
                                }
                                last = rec[0];
                                if (rec[1] == 1) {
                                        if (nd < deadly_max)
                                                deadly[nd++] = rec[0];
                                        if (nb < blocked_max)
                                                blocked[nb++] = rec[0];
                                } else if (rec[1] == 2 &&
                                           nb < blocked_max) {
                                        blocked[nb++] = rec[0];
                                }
                        }
                }
                close(pfd[0]);
                waitpid((pid_t)pid, &status, 0);
                if (clean)
                        break;
                if (++restarts > 8) {
                        dbg("census: sweep child keeps dying near nr %d, "
                            "continuing with a partial list", last);
                        rc = 1;
                        break;
                }
                dbg("census: sweep child died near nr %d (status %d), "
                    "restarting from %d", last, status, last + 1);
                start = last + 1;
                rc = 1;
        }
        *p_nb = nb;
        *p_nd = nd;
        return rc;
}

/* ------------------------------------------------------------------ */
/* The seccomp shield: census-driven syscall-stub hardening.           */
/*                                                                     */
/* The guard has one blind spot the kernel itself enforces:            */
/* force_sig() RESETS the SIGSYS disposition to SIG_DFL whenever the   */
/* signal is blocked or ignored at trap time, and glibc blocks every  */
/* signal around pthread_create/posix_spawn/fork.  Any TRAP-class     */
/* blocked syscall issued inside such a window therefore kills the    */
/* guest with no handler run and no log -- the silent "signal 31,     */
/* exit 159" death.  KILL-class actions bypass the handler at all     */
/* times.  The census cannot see either case: its probes run with a   */
/* clean signal mask.                                                 */
/*                                                                     */
/* Installing our own ERRNO filter does NOT help: the kernel evaluates */
/* every filter on the stack and the LOWEST action value wins         */
/* (verified on 5.10: an older TRAP, 0x00030000, always beats a newer */
/* ERRNO, 0x00050026).  There is no action below TRAP to pre-empt     */
/* with, so the only in-process counter left is the one the ptrace    */
/* backend uses too: never let the guest ISSUE a blocked syscall.     */
/*                                                                     */
/* The shield therefore scans the executable segments of every loaded */
/* object (guest libc, loader, ...) for the syscall stubs --          */
/* aarch64: "movz x8, #NR ; svc #0", x86_64: "mov eax, NR ; syscall"  */
/* -- of exactly the numbers the census found blocked, and patches    */
/* them in place to return -ENOSYS.  That is byte-for-byte the value  */
/* the guard would have emulated, so guest semantics are unchanged    */
/* where the guard worked, and strictly better where it could not run */
/* (blocked-mask windows, KILL-class actions).  Only stub patterns of */
/* blocked numbers are touched; a "movz x8, #NR; svc #0" pair IS a    */
/* syscall of NR, so a match can never be a false one.                */
/*                                                                     */
/* The census result is cached per kernel release in PROOT_TMP_DIR:   */
/* the sweep forks ~700 disposable probes (a few seconds), so only    */
/* the first guest launch pays for it.  NPROOT_SHIELD=0 disables the  */
/* shield; NPROOT_SHIELD=1 forces it on non-Android kernels (tests).  */
/* ------------------------------------------------------------------ */
#define NPROOT_SHIELD_MAX_NR 512
static unsigned char g_shield_blocked[(NPROOT_SHIELD_MAX_NR + 7) / 8];
/* Set once a verified census list has been marked: gates the generic
 * syscall() door below (the census probes themselves go through that
 * door and must keep trapping, so the door only closes AFTER the
 * census is done). */
static volatile int g_shield_armed;

static void shield_mark(const int *nrs, int n)
{
        int i;

        for (i = 0; i < n; i++)
                if (nrs[i] >= 0 && nrs[i] < NPROOT_SHIELD_MAX_NR)
                        g_shield_blocked[nrs[i] >> 3] |=
                                (unsigned char)(1u << (nrs[i] & 7));
        if (n > 0)
                __atomic_store_n(&g_shield_armed, 1, __ATOMIC_RELEASE);
}

static int shield_is_blocked(unsigned nr)
{
        if (nr >= NPROOT_SHIELD_MAX_NR)
                return 0;
        return (g_shield_blocked[nr >> 3] >> (nr & 7)) & 1;
}

/* mprotect the covering pages RWX, memcpy the replacement, restore.
 * Returns 1 on success, 0 if the pages could not be made writable --
 * callers must count only real patches, a silently skipped one would
 * fake the whole shield as working (hardened>0 means patched). */

/* Deferred patching: scanning only COLLECTS sites; the pages are then
 * made writable once per contiguous run.  The old per-stub flow issued
 * four mprotect calls per stub (two sites x RW + restore), which on a
 * 59-stub libc meant 236 mprotect syscalls per exec -- most of the
 * visible per-command latency.  One bulk round costs a handful. */
#define NPROOT_PATCH_MAX 1024

struct shield_patch {
        void *addr;
        const void *rep;
        size_t rep_len;
};

static struct shield_patch g_shield_patches[NPROOT_PATCH_MAX];
static int g_shield_npatches;

static void shield_collect(void *addr, const void *rep, size_t rep_len)
{
        if (g_shield_npatches < NPROOT_PATCH_MAX) {
                g_shield_patches[g_shield_npatches].addr = addr;
                g_shield_patches[g_shield_npatches].rep = rep;
                g_shield_patches[g_shield_npatches].rep_len = rep_len;
                g_shield_npatches++;
        }
}

static int shield_patch_cmp(const void *a, const void *b)
{
        uintptr_t xa = (uintptr_t)((const struct shield_patch *)a)->addr;
        uintptr_t xb = (uintptr_t)((const struct shield_patch *)b)->addr;

        return xa < xb ? -1 : (xa > xb ? 1 : 0);
}

static int shield_patch_at(void *addr, size_t len,
                           const void *rep, size_t rep_len)
{
        size_t pg = (size_t)sysconf(_SC_PAGESIZE);
        uintptr_t page = (uintptr_t)addr & ~((uintptr_t)pg - 1);
        uintptr_t endp = ((uintptr_t)addr + len + pg - 1) &
                         ~((uintptr_t)pg - 1);

        if (mprotect((void *)page, endp - page,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
                return 0;
        memcpy(addr, rep, rep_len);
        mprotect((void *)page, endp - page, PROT_READ | PROT_EXEC);
        return 1;
}

/* Apply every collected site: sort by address, group the covering
 * pages into runs, mprotect each run RWX once, write, restore once.
 * A run whose mprotect fails falls back to the per-stub path so the
 * count still only reflects sites actually patched. */
static int shield_apply_patches(void)
{
        size_t pg = (size_t)sysconf(_SC_PAGESIZE);
        int base, ok = 0;

        if (g_shield_npatches == 0)
                return 0;
        qsort(g_shield_patches, (size_t)g_shield_npatches,
              sizeof(g_shield_patches[0]), shield_patch_cmp);
        base = 0;
        while (base < g_shield_npatches) {
                uintptr_t start = (uintptr_t)g_shield_patches[base].addr &
                                  ~((uintptr_t)pg - 1);
                uintptr_t end = start + pg;
                int i2;

                for (i2 = base + 1; i2 < g_shield_npatches; i2++) {
                        uintptr_t page =
                                (uintptr_t)g_shield_patches[i2].addr &
                                ~((uintptr_t)pg - 1);

                        if (page < end)
                                continue;       /* inside the run */
                        if (page == end) {
                                end += pg;
                                continue;
                        }
                        break;                  /* next run starts here */
                }
                if (mprotect((void *)start, end - start,
                             PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
                        int j;

                        for (j = base; j < i2; j++) {
                                memcpy(g_shield_patches[j].addr,
                                       g_shield_patches[j].rep,
                                       g_shield_patches[j].rep_len);
                                ok++;
                        }
                        mprotect((void *)start, end - start,
                                 PROT_READ | PROT_EXEC);
                } else {
                        int j;

                        for (j = base; j < i2; j++) {
                                if (shield_patch_at(
                                            g_shield_patches[j].addr,
                                            g_shield_patches[j].rep_len,
                                            g_shield_patches[j].rep,
                                            g_shield_patches[j].rep_len))
                                        ok++;
                        }
                }
                base = i2;
        }
        g_shield_npatches = 0;
        return ok;
}

/* ---- EFAULT-safe view of the scanned memory ------------------------
 * The scan used to read the guest mappings straight out of the live
 * address space, which is exactly what /proc/self/maps promises is
 * mapped.  On a real musl device that read died with SIGBUS
 * BUS_ADRERR (si_code=2) at a FIXED offset inside an executable
 * file-backed mapping: a mapping can cover pages the backing file no
 * longer provides (a short or mutated rootfs image), and nobody
 * touches those pages until this scanner comes along -- the loader
 * only reads headers/dynamic/relocations, and the guest has not
 * started running yet.  process_vm_readv(2) on self answers EFAULT
 * for such pages instead of faulting, so the snapshot copies the
 * range page-by-page, 0xFF-fills whatever is unreadable (no stub
 * pattern can match 0xFF), and the scan proceeds over what is really
 * there. */
static int g_shield_pvmr;       /* 0 unknown, 1 usable, -1 unusable */

static long shield_pvmr_copy(void *local, uintptr_t remote, size_t len)
{
        struct iovec liov, riov;
        static long pid = -1;

        if (pid < 0)
                pid = syscall(NPROOT_SYS_GETPID);
        liov.iov_base = local;
        liov.iov_len = len;
        riov.iov_base = (void *)remote;
        riov.iov_len = len;
        return syscall(NPROOT_SYS_PROCESS_VM_READV, pid,
                       &liov, 1UL, &riov, 1UL, 0UL);
}

/* One-time probe against the shim's own data (always mapped): a
 * failure here means the syscall itself is unavailable -- old kernel,
 * or the app filter blocks/traps it, in which case the generic
 * syscall() door refuses the number before the kernel ever sees it.
 * The caller then scans the live memory as before, which is fine on
 * every kernel where no mapping covers pages beyond the backing
 * file's EOF (i.e. everywhere this crash has not been observed). */
static int shield_pvmr_usable(void)
{
        int probe = 0;
        long r;

        if (g_shield_pvmr == 0) {
                r = shield_pvmr_copy(&probe, (uintptr_t)&probe,
                                     sizeof(probe));
                g_shield_pvmr = (r == (long)sizeof(probe)) ? 1 : -1;
        }
        return g_shield_pvmr > 0;
}

/* Copy [start, end) into a fresh anonymous buffer.  Returns 0 with
 * *@data_out = the buffer (munmap it once scanned, length = end -
 * start); unreadable pages are 0xFF-filled and counted in
 * *@skipped_out.  Returns -1 when process_vm_readv cannot be used --
 * the caller falls back to scanning the live memory. */
static int shield_snapshot_range(uintptr_t start, uintptr_t end,
                                 unsigned char **data_out, int *skipped_out)
{
        size_t pg = (size_t)sysconf(_SC_PAGESIZE);
        size_t len = (size_t)(end - start), done = 0, chunk;
        unsigned char *buf;
        long r;

        *skipped_out = 0;
        buf = mmap(NULL, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (buf == MAP_FAILED)
                return -1;
        while (done < len) {
                r = shield_pvmr_copy(buf + done, start + done,
                                     len - done);
                if (r > 0) {
                        done += (size_t)r;
                        continue;
                }
                if (r < 0 && errno != EFAULT) {
                        munmap(buf, len);
                        return -1;
                }
                /* a page in the rest is unreadable: walk the remainder
                 * one page at a time, skipping whatever faults */
                for (;;) {
                        chunk = pg - ((start + done) & (pg - 1));
                        if (chunk > len - done)
                                chunk = len - done;
                        r = shield_pvmr_copy(buf + done, start + done,
                                             chunk);
                        if (r == (long)chunk) {
                                done += chunk;
                        } else {
                                if (r < 0 && errno != EFAULT &&
                                    errno != ENOMEM) {
                                        munmap(buf, len);
                                        return -1;
                                }
                                memset(buf + done, 0xFF, chunk);
                                done += chunk;
                                (*skipped_out)++;
                        }
                        if (done >= len)
                                break;
                }
        }
        *data_out = buf;
        return 0;
}

/* Scan [start, end) for stubs of blocked numbers; @data is the bytes
 * to scan (a snapshot buffer, or (const unsigned char *)start for the
 * legacy live-memory scan).  Patch sites are still reported as guest
 * addresses (start + offset).  Returns patches made. */
static int shield_scan_range(uintptr_t start, uintptr_t end,
                             const unsigned char *data)
{
        uintptr_t len, off;
        int patched = 0;

        if (end <= start)
                return 0;
        len = end - start;

#if defined(__aarch64__)
        /* mov x0, #-ENOSYS ; nop -- the ORIGINAL code after the svc
         * (cmp/ret error handling) keeps running: a mid-function stub
         * (setuid's raw-syscall path) must not get a "ret" injected */
        static const unsigned int rep[2] = { 0x928004A0u, 0xD503201Fu };

        for (off = 0; off + 8 <= len; off += 4) {
                unsigned int ins, nr;
                int w, svc_w = 0;

                memcpy(&ins, data + off, 4);
                /* The fixed pattern INCLUDING Rd: syscall numbers go in
                 * x8 by ABI, and glibc/bionic stubs are always "movz
                 * x8, #nr".  0xD2800008 keeps the x8 register field in
                 * the compare -- a mask that drops Rd would also need
                 * to compare against 0xD2800000 AND read Rd, which is
                 * exactly how a "hardened 0" regression looked on a
                 * real device (every x8 stub was silently rejected).
                 *
                 * glibc's C-wrapper syscalls -- faccessat2, openat2,
                 * statx, close_range, anything implemented in C via
                 * INTERNAL_SYSCALL -- emit the 32-bit form "movz w8,
                 * #nr" (0x52800008) instead; W8 zero-extends into X8
                 * before the svc, so the kernel sees the same number.
                 * On the real-device log that motivated this matcher,
                 * faccessat2 (nr 439) sat blocked-but-unpatched for
                 * exactly this reason while 58 X8-form stubs were
                 * hardened.  Accept both. */
                if ((ins & 0xFFE0001Fu) != 0xD2800008u &&
                    (ins & 0xFFE0001Fu) != 0x52800008u)
                        continue;       /* not "movz x8/w8, #imm16" */
                nr = (ins >> 5) & 0xFFFFu;
                if (!shield_is_blocked(nr))
                        continue;
                /* The svc is USUALLY the next word, but compiler
                 * scheduling may interleave clobber-free instructions
                 * between the number load and the svc.  Search a
                 * window so such stubs are still hardened; a stray
                 * "movz x8, #imm" that never feeds an svc is left
                 * alone (windows without svc are not patch targets).
                 * Another x8/w8 number load before the svc means the
                 * first svc would execute THAT load's number, so the
                 * pairing is ambiguous -- stop there rather than
                 * patch the wrong svc (the scanner picks the pair up
                 * from that load instead). */
                for (w = 1; w <= 8; w++) {
                        unsigned int word;

                        if (off + 4 + 4 * w > len)
                                break;
                        memcpy(&word, data + off + 4 * w, 4);
                        if (word == 0xD4000001u) {
                                svc_w = w;
                                break;  /* "svc #0" found */
                        }
                        if ((word & 0xFFE0001Fu) == 0xD2800008u ||
                            (word & 0xFFE0001Fu) == 0x52800008u)
                                break;
                }
                if (svc_w == 0)
                        continue;       /* no svc consuming this movz */
                shield_collect((void *)(start + off), &rep[0], 4);
                shield_collect((void *)(start + off + 4 * svc_w),
                               &rep[1], 4);
                patched++;
                dbg("shield: queued nr=%u stub at %p (svc +%d)",
                    nr, (void *)(start + off), svc_w);
                off += 4 * svc_w;       /* consumed through the svc */
        }
#elif defined(__x86_64__)
        /* mov eax, -ENOSYS ; nop ; nop -- same rule: the original
         * cmp/jae/ret error handling after the syscall keeps running */
        static const unsigned char rep[7] =
                { 0xB8, 0xDA, 0xFF, 0xFF, 0xFF, 0x90, 0x90 };

        for (off = 0; off + 7 <= len; off++) {
                const unsigned char *p = data + off;
                unsigned nr;

                if (p[0] != 0xB8 || p[5] != 0x0F || p[6] != 0x05)
                        continue;       /* not "mov eax, imm32; syscall" */
                memcpy(&nr, p + 1, 4);
                if (!shield_is_blocked(nr))
                        continue;
                /* the patch site is the GUEST address (start + off); p
                 * may point into the snapshot buffer */
                shield_collect((void *)(start + off), rep, sizeof(rep));
                patched++;
                dbg("shield: queued nr=%u stub at %p", nr,
                    (void *)(start + off));
                off += 6;
        }
#endif
        return patched;
}

/* Walk the executable file-backed mappings from /proc/self/maps --
 * libc-agnostic (bionic's <link.h> does not expose dl_phdr_info to
 * zig builds), and it also covers static guests.  The shim itself is
 * skipped: its sigreturn stub (mov eax,15; syscall) must never be
 * hardened even if the filter ever traps rt_sigreturn. */
#define NPROOT_SHIELD_MAPS_BUF 16384

/* self-description for the summary line: how many executable mappings
 * the walk actually scanned -- a real-device log with "hardened 0"
 * and a healthy scanned count points at the matcher, a scanned count
 * of 0 points at the maps parser */
static int g_shield_scan_ranges;

/* Hand-rolled parsers: glibc 2.38+ redirects strtol/strtoul to
 * __isoc23_* symbols (versioned GLIBC_2.38), which would make the
 * shim unloadable on older guest libcs. */
static unsigned long shield_parse_hex(const char **pp)
{
        unsigned long v = 0;
        const char *p = *pp;

        for (;;) {
                int c = *p, d;

                if (c >= '0' && c <= '9')
                        d = c - '0';
                else if (c >= 'a' && c <= 'f')
                        d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F')
                        d = c - 'A' + 10;
                else
                        break;
                v = v * 16ul + (unsigned long)d;
                p++;
        }
        *pp = p;
        return v;
}

static long shield_parse_dec(const char **pp)
{
        long v = 0;
        const char *p = *pp;
        int neg = 0;

        if (*p == '-') {
                neg = 1;
                p++;
        }
        while (*p >= '0' && *p <= '9') {
                v = v * 10 + (*p - '0');
                p++;
        }
        *pp = p;
        return neg ? -v : v;
}

static int shield_harden_maps(void)
{
        char buf[NPROOT_SHIELD_MAPS_BUF + 2048];
        char line[1024];
        size_t have = 0;
        long fd;
        int patched = 0;

        fd = syscall(NPROOT_SYS_OPENAT, (unsigned long)-100 /* AT_FDCWD */,
                     "/proc/self/maps", 0UL, 0UL);
        if (fd < 0)
                return 0;
        for (;;) {
                long n = syscall(NPROOT_SYS_READ, fd,
                                 buf + have,
                                 (long)(sizeof(buf) - 1 - have));
                char *nl, *p;

                if (n <= 0)
                        break;
                have += (size_t)n;
                buf[have] = '\0';
                p = buf;
                while ((nl = strchr(p, '\n')) != NULL) {
                        unsigned long start, end;
                        char *q, *path;
                        int perms_x = 0;

                        *nl = '\0';
                        if (strlen(p) < sizeof(line)) {
                                memcpy(line, p, strlen(p) + 1);
                                const char *cp = line;

                                start = shield_parse_hex(&cp);
                                q = (char *)cp;
                                if (*q == '-') {
                                        q++;
                                        cp = q;
                                        end = shield_parse_hex(&cp);
                                        q = (char *)cp;
                                        /* "start-end perms offset dev inode
                                         * path": the path is the field after
                                         * the fifth space-adjacent token;
                                         * the executable bit is the third
                                         * character of the perms field */
                                        path = NULL;
                                        if (end > start) {
                                                int sp, fields = 0;

                                                for (sp = 0; line[sp] != '\0';
                                                     sp++) {
                                                        if (line[sp] == ' ' &&
                                                            line[sp + 1] != ' ' &&
                                                            line[sp + 1] != '\0') {
                                                                fields++;
                                                                if (fields == 1)
                                                                        perms_x = (line[sp + 3] == 'x');
                                                        }
                                                        if (fields == 5)
                                                                break;
                                                }
                                                if (fields == 5 &&
                                                    line[sp] == ' ' &&
                                                    line[sp + 1] == '/' )
                                                        path = line + sp + 1;
                                        }
                                        if (path != NULL && perms_x &&
                                            strncmp(path, "/system/lib", 11) != 0 &&
                                            strstr(path, "libnproot") == NULL) {
                                                int hits, skipped = 0;
                                                unsigned char *snap = NULL;
                                                const unsigned char *data =
                                                        (const unsigned char *)
                                                        start;

                                                g_shield_scan_ranges++;
                                                if (shield_pvmr_usable() &&
                                                    shield_snapshot_range(
                                                            start, end, &snap,
                                                            &skipped) == 0)
                                                        data = snap;
                                                hits = shield_scan_range(start,
                                                                         end,
                                                                         data);
                                                if (snap != NULL)
                                                        munmap(snap,
                                                               (size_t)(end -
                                                                        start));
                                                /* count STUBS, not mappings:
                                                 * "hardened 3" once meant "3
                                                 * mappings had hits" while 54
                                                 * stubs had actually been
                                                 * patched -- wildly misleading
                                                 * on a diagnosis log */
                                                patched += hits;
                                                if (skipped > 0)
                                                        dbg("shield: %s: "
                                                            "skipped %d unreada"
                                                            "ble page(s) in "
                                                            "[%lx,%lx)", path,
                                                            skipped,
                                                            (unsigned long)start,
                                                            (unsigned long)end);
                                        }
                                }
                        }
                        p = nl + 1;
                }
                have -= (size_t)(p - buf);
                memmove(buf, p, have);
        }
        syscall(NPROOT_SYS_CLOSE, fd);
        /* one bulk mprotect round covers everything collected above;
         * the return value is the count of sites actually written */
        if (g_shield_npatches > 0)
                patched = shield_apply_patches();
        return patched;
}

static void shield_cache_path(char *buf, size_t cap)
{
        const char *dir = getenv("PROOT_TMP_DIR");
        struct utsname un;
        char rel[128];
        size_t i;

        if (dir == NULL || dir[0] == '\0')
                dir = getenv("TMPDIR");
        if (dir == NULL || dir[0] == '\0')
                dir = "/data/data/com.termux/files/usr/tmp";
        rel[0] = '?';
        rel[1] = '\0';
        if (uname(&un) == 0) {
                snprintf(rel, sizeof(rel), "%s", un.release);
                for (i = 0; rel[i]; i++)
                        if (!((rel[i] >= '0' && rel[i] <= '9') ||
                              (rel[i] >= 'a' && rel[i] <= 'z') ||
                              (rel[i] >= 'A' && rel[i] <= 'Z') ||
                              rel[i] == '.' || rel[i] == '-' ||
                              rel[i] == '_'))
                                rel[i] = '_';
        }
        snprintf(buf, cap, "%s/nproot-seccomp-v1-%s", dir, rel);
}

/* -1 = no usable cache, otherwise the cached count (0 = verified
 * "nothing blocked").  A cache written for a different kernel is
 * worthless: the filter ships with the OS. */
static int shield_cache_load(int *nrs, int max)
{
        char path[512], buf[8192];
        struct utsname un;
        char *p, *nl;
        long fd, n, len;

        shield_cache_path(path, sizeof(path));
        /* raw syscalls: the interposed open()/getpid() would push the
         * cache path through the shim's own translation table */
        fd = syscall(NPROOT_SYS_OPENAT, (unsigned long)-100 /* AT_FDCWD */,
                     path, 0UL /* O_RDONLY */, 0UL);
        if (fd < 0)
                return -1;
        len = (int)syscall(NPROOT_SYS_READ, fd, buf, sizeof(buf) - 1);
        syscall(NPROOT_SYS_CLOSE, fd);
        if (len <= 0)
                return -1;
        buf[len] = '\0';
        if (strncmp(buf, "v1 ", 3) != 0)
                return -1;
        nl = strchr(buf, '\n');
        if (nl == NULL)
                return -1;
        *nl = '\0';
        if (uname(&un) != 0 || strcmp(buf + 3, un.release) != 0)
                return -1;
        n = 0;
        p = nl + 1;
        while (*p != '\0' && n < max) {
                long v;
                const char *before;

                /* the save format is " %d": the leading space before
                 * every number used to stop this parser dead on the
                 * first field, so the cache NEVER loaded and every
                 * process re-ran the whole ~700-probe sweep (the
                 * per-command latency on the device).  Skip separators
                 * before each number. */
                while (*p == ' ' || *p == '\n' || *p == '\t')
                        p++;
                before = p;

                v = shield_parse_dec((const char **)&p);
                if (p == before)
                        break;          /* not a number: stop parsing */
                if (v >= 0 && v <= 2000)
                        nrs[n++] = (int)v;
                while (*p == ' ' || *p == '\n')
                        p++;
        }
        return n;
}

static void shield_cache_save(const int *nrs, int n)
{
        char path[512], tmp[560], line[2600], *p;
        struct utsname un;
        long fd;
        int i;
        ssize_t ignored;

        if (uname(&un) != 0)
                return;
        shield_cache_path(path, sizeof(path));
        snprintf(tmp, sizeof(tmp), "%s.%ld", path,
                 syscall(NPROOT_SYS_GETPID));
        syscall(NPROOT_SYS_UNLINKAT, (unsigned long)-100, tmp, 0UL);
        fd = syscall(NPROOT_SYS_OPENAT, (unsigned long)-100, tmp,
                     0100 | 01 /* O_CREAT|O_WRONLY */ | 02000 /* O_TRUNC */,
                     0600ul);
        if (fd < 0)
                return;
        p = line + snprintf(line, sizeof(line) - 2, "v1 %s\n", un.release);
        for (i = 0; i < n; i++)
                p += snprintf(p, 12, " %d", nrs[i]);
        *p++ = '\n';
        ignored = write((int)fd, line, (size_t)(p - line));
        if (syscall(NPROOT_SYS_CLOSE, fd) == 0 &&
            syscall(NPROOT_SYS_RENAMEAT, (unsigned long)-100,
                    tmp, (unsigned long)-100, path) != 0)
                syscall(NPROOT_SYS_UNLINKAT, (unsigned long)-100, tmp, 0UL);
        (void)ignored;
}

static int android_host(void)
{
        struct utsname un;

        return uname(&un) == 0 && strstr(un.release, "android") != NULL;
}

static void shield_log(const char *fmt, ...)
{
        char buf[256];
        va_list ap;
        int n;

        memcpy(buf, "[nproot] ", 9);
        va_start(ap, fmt);
        n = vsnprintf(buf + 9, sizeof(buf) - 16, fmt, ap);
        va_end(ap);
        if (n > 0) {
                size_t len = (size_t)n + 9;

                if (len > sizeof(buf) - 2)
                        len = sizeof(buf) - 2;
                buf[len++] = '\n';
                write(2, buf, len);
        }
}

/* Arm the shield from a blocked-number list: mark the bitmap and
 * harden every loaded object's stubs. */
static int shield_arm(const int *nrs, int n)
{
        shield_mark(nrs, n);
        return shield_harden_maps();
}

/* Ordinary guest launch on an Android kernel: harden the stubs from
 * the cached census, running the sweep once, silently, when no cache
 * exists yet.  Non-Android kernels have no app filter -- skip the
 * fork cost entirely. */
static void shield_from_cache(void)
{
        static const int nr_max = 463;
        int blocked[512], deadly[512];
        int nb = 0, nd = 0, n, partial = 0, patched;

        if (getenv("NPROOT_SHIELD") != NULL &&
            strcmp(getenv("NPROOT_SHIELD"), "0") == 0)
                return;
        n = shield_cache_load(blocked, 512);
        if (n < 0 || (n == 0 && android_host())) {
                /* An empty census on a filtered kernel is not
                 * trustworthy: a poisoned or half-written cache, or a
                 * quiet sweep whose children kept dying (the restart
                 * chatter is debug-gated, so the failure was silent),
                 * would otherwise keep the shield disarmed forever
                 * after -- observed on the device as an early death
                 * with "census found nothing blocked".  Re-sweep; an
                 * empty result is only believed when this process
                 * proved it itself. */
                g_census_quiet = 1;
                partial = census_sweep(blocked, 512, &nb,
                                       deadly, 512, &nd, nr_max);
                g_census_quiet = 0;
                if (partial == 0)
                        shield_cache_save(blocked, nb);
                n = nb;
        }
        if (n > 0) {
                patched = shield_arm(blocked, n);
                /* the per-process summary used to be unconditional:
                 * every exec of every command printed one line to the
                 * terminal.  Quiet unless debugging now. */
                if (g_debug)
                        shield_log("seccomp shield: hardened %d blocked-syscall "
                                   "stubs (census: %d blocked, scanned %d exec "
                                   "mappings)", patched, n, g_shield_scan_ranges);
        } else if (n == 0 && partial == 0) {
                if (g_debug)
                        shield_log("seccomp shield: census found nothing blocked");
        } else if (n == 0) {
                shield_log("seccomp shield: census FAILED (partial "
                           "sweep) -- shield NOT armed; re-run with "
                           "NPROOT_DEBUG=1");
        }
}

/* Explicit census (NPROOT_CENSUS=1, launcher debug level): sweep
 * verbosely, print the two summary lines, arm the shield from the
 * fresh list and refresh the cache. */
static void seccomp_census(void)
{
        static const int nr_max = 463;
        int blocked[512], deadly[512];
        int nb = 0, nd = 0, i, partial;
        char line[2600], *p;
        struct utsname un;
        ssize_t ignored;

        if (uname(&un) == 0) {
                int n = snprintf(line, sizeof(line),
                                 "[nproot] census: kernel %s %s %s\n",
                                 un.sysname, un.release, un.machine);
                if (n > 0)
                        ignored = write(2, line, (size_t)n);
        }
        partial = census_sweep(blocked, 512, &nb, deadly, 512, &nd, nr_max);
        p = line + snprintf(line, sizeof(line) - 8,
                            "[nproot] census: filter blocks %d:%s", nb,
                            partial ? " (partial)" : "");
        for (i = 0; i < nb && p < line + sizeof(line) - 12; i++)
                p += snprintf(p, 12, " %d", blocked[i]);
        *p++ = '\n';
        ignored = write(2, line, (size_t)(p - line));
        p = line + snprintf(line, sizeof(line) - 8,
                            "[nproot] census: guard cannot save %d:", nd);
        for (i = 0; i < nd && p < line + sizeof(line) - 12; i++)
                p += snprintf(p, 12, " %d", deadly[i]);
        *p++ = '\n';
        ignored = write(2, line, (size_t)(p - line));
        if (nb > 0) {
                int patched = shield_arm(blocked, nb);

                snprintf(line, sizeof(line),
                         "[nproot] shield: hardened %d blocked-syscall "
                         "stubs (census: %d blocked, %d unsaveable, "
                         "scanned %d exec mappings)\n",
                         patched, nb, nd, g_shield_scan_ranges);
                ignored = write(2, line, strlen(line));
        }
        if (partial == 0)
                shield_cache_save(blocked, nb);
        (void)ignored;
}

/* Constructors of preloaded libraries may run AFTER other objects'
 * constructors (glibc runs them in reverse link-map order), so guest
 * code can call our hooks before the constructor had a chance: every
 * hook therefore ensures the real pointers are resolved first.  */
static void init_real_all_once(void)
{
        static int inited;

        if (__atomic_load_n(&inited, __ATOMIC_ACQUIRE))
                return;
        init_real_all();
        __atomic_store_n(&inited, 1, __ATOMIC_RELEASE);
}

__attribute__((constructor))
static void nproot_preload_init(void)
{
        static const char none[] = "";

        g_root = getenv("NPROOT_ROOT");
        g_loader = getenv("NPROOT_LOADER");
        g_debug = getenv("NPROOT_DEBUG") != NULL;

        /* Same-zip assertion: the launcher exports the version string
         * its own build embedded.  A preload left over from an older
         * install silently misses every fix the installed launcher's
         * release advertises (observed in the field as "still dying
         * after the upgrade" when only the nproot binary had been
         * replaced).  Not debug-gated: this is exactly the silent
         * misconfiguration class worth shouting about. */
        if (NPROOT_BUILD_ID[0] != '\0') {
                const char *bid = getenv("NPROOT_BUILD_ID");

                if (bid != NULL && strcmp(bid, NPROOT_BUILD_ID) != 0) {
                        static const char m1[] =
                                "[nproot] \u8b66\u544a: preload/libnproot.so \u4e0e nproot \u4e3b\u7a0b\u5e8f\u7248\u672c\u4e0d\u4e00\u81f4\uff08shim="
                                NPROOT_BUILD_ID "\uff0c\u4e3b\u7a0b\u5e8f=";
                        static const char m2[] =
                                "\uff09\u2014\u2014\u8bf7\u6574\u5957\u91cd\u65b0\u5b89\u88c5\uff1anproot \u4e0e preload/ \u5fc5\u987b\u6765\u81ea\u540c\u4e00\u4e2a zip \u5305\n";
                        size_t __attribute__((unused)) l1 = sizeof(m1) - 1;
                        ssize_t ig;

                        ig = write(2, m1, l1);
                        ig = write(2, bid, strlen(bid));
                        ig = write(2, m2, sizeof(m2) - 1);
                        (void)ig;
                }
        }

        /* A posix_spawn()/vfork child inherits the parent's
         * mid-window all-signals-blocked mask THROUGH execve (the
         * kernel keeps t->blocked), and glibc's internal exec paths
         * never cross a hook we could unblock from.  Clear SIGSYS
         * before anything else runs; the self-healing unblock also
         * re-arms the guard if a previous force_sig() reset it, which
         * turns a pending SIG_DFL kill into a harmless emulated
         * return. */
        nproot_unblock_sigsys();

        /* The SIGSYS guard, the libc patches and the census do not
         * depend on any nproot environment, so they run BEFORE the
         * NPROOT_ROOT gate below.  That makes the shim usable as a
         * standalone probe on any Android process -- Termux shell,
         * AVD runner, device shell -- without a guest:
         *
         *   LD_PRELOAD=<shim> NPROOT_CENSUS=1 /system/bin/sh -c :
         *
         * which prints the whole picture of the filter this process
         * inherited (zygote's app policy on a device or emulator),
         * including whether blocks are catchable TRAPs or uncatchable
         * KILLs -- exactly what a silent death needs to be explained.
         * Guest launches take the same path as before; only the order
         * within this constructor changed. */
        if (ksigaction(SIGSYS, seccomp_sigsys_emulate,
                       KSA_SIGINFO | KSA_NODEFER) == 0)
                dbg("seccomp SIGSYS guard installed");
        else
                dbg("rt_sigaction(SIGSYS) failed: %d", errno);

        /* Fatal-signal reporter (see fatal_sig_report above): the
         * device musl crash surfaced only as "signal 7, exit 135"
         * with zero evidence to work from. */
        {
                struct sigaction fsa;

                memset(&fsa, 0, sizeof(fsa));
                fsa.sa_sigaction = fatal_sig_report;
                fsa.sa_flags = SA_SIGINFO;
                sigemptyset(&fsa.sa_mask);
                sigaction(SIGILL, &fsa, NULL);
                sigaction(SIGFPE, &fsa, NULL);
                sigaction(SIGBUS, &fsa, NULL);
                sigaction(SIGSEGV, &fsa, NULL);
        }

#ifdef NPROOT_PATCH_SYSCALLS
        patch_dangerous_syscalls();
#endif

        /* One-shot census, requested by the launcher at debug level or
         * directly via NPROOT_CENSUS=1: probe every syscall number in
         * a disposable sweep child and report what this kernel's app
         * filter blocks and what not even the guard can save, then
         * arm the shield from the fresh list.  Unset first so forked
         * probes and guest children never repeat the sweep.
         *
         * Ordinary guest launches on an Android kernel take the quiet
         * path instead: load the cached census (sweeping once if it
         * does not exist yet) and arm the shield -- the guest then
         * never sees SIGSYS for any blocked syscall, which also
         * covers the all-signals-blocked fork/posix_spawn windows
         * where force_sig() resets the handler and no trap log can
         * ever appear. */
        if (getenv("NPROOT_CENSUS") != NULL) {
                unsetenv("NPROOT_CENSUS");
                seccomp_census();
        } else if (g_root != NULL &&
                   (android_host() || getenv("NPROOT_SHIELD") != NULL)) {
                shield_from_cache();
        }
        if (g_root == NULL) {
                /* Not launched by nproot-lite; stay inert.  */
                g_root = none;
                g_root_len = 0;
                return;
        }
        g_root_len = strlen(g_root);
        while (g_root_len > 1 && g_root[g_root_len - 1] == '/')
                g_root_len--;   /* normalize trailing slash */
        g_guest_is_musl = g_loader != NULL &&
                          strstr(g_loader, "ld-musl") != NULL;

        /* NPROOT_BINDS: "host:guest;host:guest" pairs.  */
        {
                static char spec[8192];
                const char *env = getenv("NPROOT_BINDS");
                char *save = NULL, *pair;

                if (env != NULL) {
                        snprintf(spec, sizeof(spec), "%s", env);
                        for (pair = strtok_r(spec, ";", &save);
                             pair != NULL && g_nb_binds < MAX_BINDS;
                             pair = strtok_r(NULL, ";", &save)) {
                                char *colon = strchr(pair, ':');

                                if (colon == NULL || colon == pair ||
                                    colon[1] == '\0')
                                        continue;
                                *colon = '\0';
                                g_binds[g_nb_binds].host = pair;
                                g_binds[g_nb_binds].host_len = strlen(pair);
                                g_binds[g_nb_binds].guest = colon + 1;
                                g_binds[g_nb_binds].guest_len =
                                        strlen(colon + 1);
                                g_nb_binds++;
                        }
                        if (pair != NULL)
                                dbg("bind list truncated at %d entries",
                                    g_nb_binds);
                }
        }

        g_fake_id0 = getenv("NPROOT_FAKEID0") != NULL;

        init_real_all_once();
        dbg("shim active, root = %.*s, loader = %s, binds = %d, fake_id0 = %d",
            (int)g_root_len, g_root, g_loader ? g_loader : "(none)",
            g_nb_binds, g_fake_id0);
}

/* ------------------------------------------------------------------ */
/* fd syscalls                                                         */
/* ------------------------------------------------------------------ */

static mode_t va_mode(int flags, va_list ap)
{
        return (flags & (O_CREAT | O_TMPFILE)) ? va_arg(ap, mode_t) : 0;
}

int open(const char *path, int flags, ...)
{
        char buf[PATH_MAX];
        mode_t mode;
        va_list ap;

        init_real_all_once();
        va_start(ap, flags);
        mode = va_mode(flags, ap);
        va_end(ap);
        return real_open(xlate_follow(buf, sizeof(buf), path), flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...)
{
        char buf[PATH_MAX];
        mode_t mode;
        va_list ap;

        init_real_all_once();
        va_start(ap, flags);
        mode = va_mode(flags, ap);
        va_end(ap);
        return real_openat(dirfd, xlate_follow(buf, sizeof(buf), path),
                           flags, mode);
}

int creat(const char *path, mode_t mode)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_creat(xlate_follow(buf, sizeof(buf), path), mode);
}

#ifdef __GLIBC__
int open64(const char *path, int flags, ...)
{
        char buf[PATH_MAX];
        mode_t mode;
        va_list ap;

        init_real_all_once();
        va_start(ap, flags);
        mode = va_mode(flags, ap);
        va_end(ap);
        return real_open64(xlate_follow(buf, sizeof(buf), path), flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...)
{
        char buf[PATH_MAX];
        mode_t mode;
        va_list ap;

        init_real_all_once();
        va_start(ap, flags);
        mode = va_mode(flags, ap);
        va_end(ap);
        return real_openat64(dirfd, xlate_follow(buf, sizeof(buf), path),
                             flags, mode);
}

int creat64(const char *path, mode_t mode)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_creat64(xlate_follow(buf, sizeof(buf), path), mode);
}
#endif /* __GLIBC__ */

/* ------------------------------------------------------------------ */
/* stat family                                                        */
/* ------------------------------------------------------------------ */

/* Rewrite ownership to root:0:0 when -0 emulation is on, so guest
 * software (dpkg, pacman, ...) sees the identity it asked proot for. */
static void fake_ids_stat(void *st, uid_t *uid, gid_t *gid)
{
        (void) st;
        if (g_fake_id0) {
                *uid = 0;
                *gid = 0;
        }
}

/* APT checks free space by pathname. libc's internal filesystem calls
 * need not pass through our stat wrappers. musl aliases the 64 variants. */
#define WRAP_FS_STATS(fn)                                             \
        int fn(const char *path, struct fn *st)                       \
        {                                                             \
                char buf[PATH_MAX];                                   \
                init_real_all_once();                                 \
                return real_##fn(xlate_follow(buf, sizeof(buf), path), st); \
        }
WRAP_FS_STATS(statvfs)
WRAP_FS_STATS(statfs)
#ifdef __GLIBC__
WRAP_FS_STATS(statvfs64)
WRAP_FS_STATS(statfs64)
#endif
#undef WRAP_FS_STATS

int stat(const char *path, struct stat *st)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_stat(xlate_follow(buf, sizeof(buf), path), st);
        if (rc == 0)
                fake_ids_stat(NULL, &st->st_uid, &st->st_gid);
        return rc;
}

int lstat(const char *path, struct stat *st)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_lstat(xlate(buf, sizeof(buf), path), st);
        if (rc == 0)
                fake_ids_stat(NULL, &st->st_uid, &st->st_gid);
        return rc;
}

int fstatat(int dirfd, const char *path, struct stat *st, int flags)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        if (flags & AT_SYMLINK_NOFOLLOW)
                rc = real_fstatat(dirfd, xlate(buf, sizeof(buf), path),
                                  st, flags);
        else
                rc = real_fstatat(dirfd, xlate_follow(buf, sizeof(buf), path),
                                  st, flags);
        if (rc == 0)
                fake_ids_stat(NULL, &st->st_uid, &st->st_gid);
        return rc;
}

#ifdef __GLIBC__
int stat64(const char *path, struct stat64 *st)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_stat64(xlate_follow(buf, sizeof(buf), path), st);
        if (rc == 0)
                fake_ids_stat(NULL, &st->st_uid, &st->st_gid);
        return rc;
}

int lstat64(const char *path, struct stat64 *st)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_lstat64(xlate(buf, sizeof(buf), path), st);
        if (rc == 0)
                fake_ids_stat(NULL, &st->st_uid, &st->st_gid);
        return rc;
}

int fstatat64(int dirfd, const char *path, struct stat64 *st, int flags)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        if (flags & AT_SYMLINK_NOFOLLOW)
                rc = real_fstatat64(dirfd, xlate(buf, sizeof(buf), path),
                                    st, flags);
        else
                rc = real_fstatat64(dirfd, xlate_follow(buf, sizeof(buf), path),
                                    st, flags);
        if (rc == 0)
                fake_ids_stat(NULL, &st->st_uid, &st->st_gid);
        return rc;
}
#endif /* __GLIBC__ */

/* Coreutils calls libc statx directly and does not fall back to fstatat
 * when the host happens to have a file at the same path. */
int statx(int dirfd, const char *pathname, int flags,
          unsigned int mask, struct statx *statxbuf)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        if (real_statx == NULL) {
                errno = ENOSYS;
                return -1;
        }
        if (flags & AT_SYMLINK_NOFOLLOW)
                pathname = xlate(buf, sizeof(buf), pathname);
        else
                pathname = xlate_follow(buf, sizeof(buf), pathname);
        rc = real_statx(dirfd, pathname, flags, mask, statxbuf);
#ifdef __GLIBC__
        if (rc == 0 && g_fake_id0)
                statxbuf->stx_uid = statxbuf->stx_gid = 0;
#endif
        return rc;
}

/* ------------------------------------------------------------------ */
/* access / metadata / directory ops                                   */
/* ------------------------------------------------------------------ */

int access(const char *path, int mode)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_access(xlate_follow(buf, sizeof(buf), path), mode);
        /* -0: pretend read/execute access exists, as the kernel would
         * allow it for root; write access stays honest.  */
        if (rc < 0 && g_fake_id0 && errno == EACCES &&
            (mode & R_OK) && !(mode & W_OK))
                return 0;
        return rc;
}

int faccessat(int dirfd, const char *path, int mode, int flags)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_faccessat(dirfd, xlate_follow(buf, sizeof(buf), path),
                            mode, flags);
        if (rc < 0 && g_fake_id0 && errno == EACCES &&
            (mode & R_OK) && !(mode & W_OK))
                return 0;
        return rc;
}

#ifdef __GLIBC__
int faccessat2(int dirfd, const char *path, int mode, int flags)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_faccessat2(dirfd, xlate_follow(buf, sizeof(buf), path),
                             mode, flags);
        if (rc < 0 && g_fake_id0 && errno == EACCES &&
            (mode & R_OK) && !(mode & W_OK))
                return 0;
        return rc;
}
#endif

int unlink(const char *path)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_unlink(xlate_follow(buf, sizeof(buf), path));
}

int unlinkat(int dirfd, const char *path, int flags)
{
        char buf[PATH_MAX];

        init_real_all_once();
        if (flags & AT_REMOVEDIR)
                return real_unlinkat(dirfd, xlate(buf, sizeof(buf), path), flags);
        return real_unlinkat(dirfd, xlate_follow(buf, sizeof(buf), path), flags);
}

int rmdir(const char *path)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_rmdir(xlate(buf, sizeof(buf), path));
}

int mkdir(const char *path, mode_t mode)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_mkdir(xlate_follow(buf, sizeof(buf), path), mode);
}

int mkdirat(int dirfd, const char *path, mode_t mode)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_mkdirat(dirfd, xlate_follow(buf, sizeof(buf), path), mode);
}

/* -0: chmod/chown succeed even where the kernel would refuse (EPERM
 * only -- ENOENT and friends stay truthful, as in proot's fake_id0). */
int chmod(const char *path, mode_t mode)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_chmod(xlate_follow(buf, sizeof(buf), path), mode);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int fchmodat(int dirfd, const char *path, mode_t mode, int flags)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_fchmodat(dirfd, xlate_follow(buf, sizeof(buf), path),
                           mode, flags);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int fchmod(int fd, mode_t mode)
{
        int rc;

        init_real_all_once();
        rc = real_fchmod(fd, mode);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int chown(const char *path, uid_t owner, gid_t group)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_chown(xlate_follow(buf, sizeof(buf), path), owner, group);
        dbg("chown(%s, %d, %d) = %d errno=%d", path, (int)owner,
            (int)group, rc, errno);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int lchown(const char *path, uid_t owner, gid_t group)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        rc = real_lchown(xlate(buf, sizeof(buf), path), owner, group);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flags)
{
        char buf[PATH_MAX];
        int rc;

        init_real_all_once();
        if (flags & AT_SYMLINK_NOFOLLOW)
                rc = real_fchownat(dirfd, xlate(buf, sizeof(buf), path),
                                   owner, group, flags);
        else
                rc = real_fchownat(dirfd, xlate_follow(buf, sizeof(buf), path),
                                   owner, group, flags);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int fchown(int fd, uid_t owner, gid_t group)
{
        int rc;

        init_real_all_once();
        rc = real_fchown(fd, owner, group);
        if (rc < 0 && g_fake_id0 && errno == EPERM)
                return 0;
        return rc;
}

int rename(const char *old, const char *new)
{
        char b1[PATH_MAX], b2[PATH_MAX];

        init_real_all_once();
        return real_rename(xlate_follow(b1, sizeof(b1), old),
                           xlate_follow(b2, sizeof(b2), new));
}

int renameat(int olddirfd, const char *old, int newdirfd, const char *new)
{
        char b1[PATH_MAX], b2[PATH_MAX];

        init_real_all_once();
        return real_renameat(olddirfd, xlate_follow(b1, sizeof(b1), old),
                             newdirfd, xlate_follow(b2, sizeof(b2), new));
}

#ifdef __GLIBC__
int renameat2(int olddirfd, const char *old, int newdirfd, const char *new,
              unsigned int flags)
{
        char b1[PATH_MAX], b2[PATH_MAX];

        init_real_all_once();
        return real_renameat2(olddirfd, xlate_follow(b1, sizeof(b1), old),
                              newdirfd, xlate_follow(b2, sizeof(b2), new),
                              flags);
}
#endif

int symlink(const char *target, const char *linkpath)
{
        char b1[PATH_MAX], b2[PATH_MAX];

        init_real_all_once();
        return real_symlink(xlate(b1, sizeof(b1), target),
                            xlate_follow(b2, sizeof(b2), linkpath));
}

int symlinkat(const char *target, int newdirfd, const char *linkpath)
{
        char b1[PATH_MAX], b2[PATH_MAX];

        init_real_all_once();
        return real_symlinkat(xlate(b1, sizeof(b1), target), newdirfd,
                              xlate_follow(b2, sizeof(b2), linkpath));
}

/* Managed Android topologies can refuse hardlink creation outright
 * (linkat(2) -> EACCES) even inside the app's own files.  apk-tools
 * 3.x writes every repository index into an O_TMPFILE and then
 * materializes it in the cache dir with
 *
 *   linkat(AT_FDCWD, "/proc/self/fd/<fd>", cachedir_fd,
 *         "APKINDEX.<repo>.tar.gz.tmp.<pid>", AT_SYMLINK_FOLLOW)
 *
 * so such a denial surfaces as apk "Permission denied" on every
 * repository while DNS, TCP and TLS are all healthy (verified: the
 * only fatal EACCES in a full traced apk run is that linkat, 2x per
 * run; busybox wget on the same URL succeeds).  Emulate the refused
 * link by copying the source into the target through the plain
 * syscalls such environments allow.  apk links into a pid-unique
 * ".tmp.<pid>" name and renames it into place itself, so a plain
 * O_EXCL create preserves the visible outcome; only inode identity
 * and link count differ from a true hardlink. */
static void linkat_fallback_debug(const char *src, const char *dst)
{
        dbg("linkat refused; emulating by copy: %s -> %s", src, dst);
}

static int linkat_copy_fallback(int olddirfd, const char *old,
                                int newdirfd, const char *new, int flags)
{
        return nproot_linkat_copy_fallback(
                olddirfd, old, newdirfd, new, flags,
                real_openat, real_fstatat, real_fchmod, real_unlinkat,
                linkat_fallback_debug);
}

int link(const char *old, const char *new)
{
        char b1[PATH_MAX], b2[PATH_MAX];
        const char *oldpath, *newpath;
        int rc;

        init_real_all_once();
        oldpath = xlate_follow(b1, sizeof(b1), old);
        newpath = xlate_follow(b2, sizeof(b2), new);
        rc = real_link(oldpath, newpath);
        if (rc == 0)
                return 0;
        if (errno != EACCES && errno != EPERM && errno != ENOSYS)
                return rc;
        return linkat_copy_fallback(AT_FDCWD, oldpath,
                                    AT_FDCWD, newpath, 0);
}

int linkat(int olddirfd, const char *old, int newdirfd, const char *new,
           int flags)
{
        char b1[PATH_MAX], b2[PATH_MAX];
        const char *oldpath, *newpath;
        int rc;

        init_real_all_once();
        oldpath = xlate_follow(b1, sizeof(b1), old);
        newpath = xlate_follow(b2, sizeof(b2), new);
        rc = real_linkat(olddirfd, oldpath, newdirfd, newpath, flags);
        if (rc == 0)
                return 0;
        if (errno != EACCES && errno != EPERM && errno != ENOSYS)
                return rc;
        return linkat_copy_fallback(olddirfd, oldpath,
                                    newdirfd, newpath, flags);
}

ssize_t readlink(const char *path, char *buf, size_t bufsz)
{
        char xb[PATH_MAX];

        init_real_all_once();
        return real_readlink(xlate(xb, sizeof(xb), path), buf, bufsz);
}

ssize_t readlinkat(int dirfd, const char *path, char *buf, size_t bufsz)
{
        char xb[PATH_MAX];

        init_real_all_once();
        return real_readlinkat(dirfd, xlate(xb, sizeof(xb), path), buf, bufsz);
}

int truncate(const char *path, off_t len)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_truncate(xlate_follow(buf, sizeof(buf), path), len);
}

#ifdef __GLIBC__
int truncate64(const char *path, off_t len)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_truncate64(xlate_follow(buf, sizeof(buf), path), len);
}
#endif

int utimes(const char *path, const struct timeval tv[2])
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_utimes(xlate_follow(buf, sizeof(buf), path), tv);
}

int utimensat(int dirfd, const char *path, const struct timespec ts[2],
              int flags)
{
        char buf[PATH_MAX];

        init_real_all_once();
        if (flags & AT_SYMLINK_NOFOLLOW)
                return real_utimensat(dirfd, xlate(buf, sizeof(buf), path),
                                      ts, flags);
        return real_utimensat(dirfd, xlate_follow(buf, sizeof(buf), path),
                              ts, flags);
}

int mknod(const char *path, mode_t mode, dev_t dev)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_mknod(xlate_follow(buf, sizeof(buf), path), mode, dev);
}

int mknodat(int dirfd, const char *path, mode_t mode, dev_t dev)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_mknodat(dirfd, xlate_follow(buf, sizeof(buf), path),
                            mode, dev);
}

/* ------------------------------------------------------------------ */
/* stdio / dirent entry points: glibc calls openat(2) internally from  */
/* these, bypassing the PLT, so hooking them (and handing them an      */
/* already-translated path) is what makes ls(1), find(1), stdio work   */
/* ------------------------------------------------------------------ */

DIR *opendir(const char *name)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_opendir(xlate_follow(buf, sizeof(buf), name));
}

FILE *fopen(const char *path, const char *mode)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_fopen(xlate_follow(buf, sizeof(buf), path), mode);
}

#ifdef __GLIBC__
FILE *fopen64(const char *path, const char *mode)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_fopen64(xlate_follow(buf, sizeof(buf), path), mode);
}
#endif

FILE *freopen(const char *path, const char *mode, FILE *stream)
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_freopen(xlate_follow(buf, sizeof(buf), path), mode, stream);
}

int scandir(const char *dir, struct dirent ***namelist,
            int (*sel)(const struct dirent *),
            int (*cmp)(const struct dirent **, const struct dirent **))
{
        char buf[PATH_MAX];

        init_real_all_once();
        return real_scandir(xlate_follow(buf, sizeof(buf), dir), namelist,
                            sel, cmp);
}

#ifdef __GLIBC__
int scandir64(const char *dir, struct dirent64 ***namelist,
              int (*sel)(const struct dirent64 *),
              int (*cmp)(const struct dirent64 **, const struct dirent64 **))
{
        char buf[PATH_MAX];

        /* on LP64 glibc, dirent64 shares the layout of dirent */
        init_real_all_once();
        return real_scandir(xlate_follow(buf, sizeof(buf), dir),
                            (struct dirent ***)namelist,
                            (int (*)(const struct dirent *))sel,
                            (int (*)(const struct dirent **,
                                     const struct dirent **))cmp);
}
#endif

void *dlopen(const char *filename, int flags)
{
        char buf[PATH_MAX];
        void *h;

        init_real_all_once();
        h = real_dlopen(xlate(buf, sizeof(buf), filename), flags);
        /* NSS modules, locale plugins, language runtimes: anything
         * mapped AFTER the constructor carries unhardened stubs of
         * blocked numbers.  The walk is idempotent -- patched stubs no
         * longer match the movz patterns -- so a plain re-run is both
         * correct and cheap. */
        if (h != NULL && __atomic_load_n(&g_shield_armed,
                                         __ATOMIC_ACQUIRE))
                shield_harden_maps();
        return h;
}

/* ------------------------------------------------------------------ */
/* getcwd: present guest-relative cwd                                  */
/* ------------------------------------------------------------------ */

char *getcwd(char *buf, size_t size)
{
        char *res;

        init_real_all_once();
        res = real_getcwd(buf, size);
        if (res != NULL && g_root_len > 0 &&
            strncmp(res, g_root, g_root_len) == 0 && res[g_root_len] == '/') {
                size_t rest = strlen(res) - g_root_len; /* keep the '/' */
                memmove(res, res + g_root_len, rest + 1);
        }
        return res;
}

/* chdir was the one path-taking syscall nobody interposed: "cd /" in
 * the guest shell therefore landed on the HOST root -- the device log
 * showed an Android /system, a Permission-denied / and /data, and a
 * "cd /root" failing because ANDROID has no /root.  Route guest
 * absolute paths through the same translation open(2) uses; relative
 * paths keep resolving against the (already host-side) cwd, and
 * fchdir takes an fd with no path at all. */
int chdir(const char *path)
{
        char buf[PATH_MAX];

        init_real_all_once();
        if (path != NULL && path[0] == '/')
                path = xlate(buf, sizeof(buf), path);
        return real_chdir(path);
}

/* ------------------------------------------------------------------ */
/* identity family: proot -0 emulation                                  */
/* ------------------------------------------------------------------ */

/* Virtual identity model, like the ptrace backend's fake_id0 extension
 * (src/extension/fake_id0/): under -0 the guest starts as virtual root
 * and the setuid(2)/setgid(2) family UPDATES the virtual ids under the
 * permission rules of man 2 setuid, while get*(2) report them.  A
 * frozen "always 0" broke apt(8)'s DropPrivileges: it drops to the
 * _apt sandbox user via setgroups()+setresgid()+setresuid() and then
 * VERIFIES the switch with getgid()/getuid(); the frozen 0 made the
 * verification fail ("Could not switch group") and every acquire
 * method died.  Plain process-global vars: identity changes are rare
 * and single-threaded in practice (apt, sshd, login), a forked child
 * inherits the current values, and an exec restarts at virtual root
 * via the constructor below. */

static uid_t v_ruid, v_euid, v_suid, v_fsuid;
static gid_t v_rgid, v_egid, v_sgid, v_fsgid;

uid_t getuid(void)
{
        init_real_all_once();
        return g_fake_id0 ? v_ruid : real_getuid();
}

uid_t geteuid(void)
{
        init_real_all_once();
        return g_fake_id0 ? v_euid : real_geteuid();
}

gid_t getgid(void)
{
        init_real_all_once();
        return g_fake_id0 ? v_rgid : real_getgid();
}

gid_t getegid(void)
{
        init_real_all_once();
        return g_fake_id0 ? v_egid : real_getegid();
}

int getresuid(uid_t *ruid, uid_t *euid, uid_t *suid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_getresuid(ruid, euid, suid);
        if (ruid != NULL) *ruid = v_ruid;
        if (euid != NULL) *euid = v_euid;
        if (suid != NULL) *suid = v_suid;
        return 0;
}

int getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_getresgid(rgid, egid, sgid);
        if (rgid != NULL) *rgid = v_rgid;
        if (egid != NULL) *egid = v_egid;
        if (sgid != NULL) *sgid = v_sgid;
        return 0;
}

/* man 2 setuid: privileged callers set the real and saved id too;
 * unprivileged ones may only switch the effective id to a value it
 * already holds.  Same shape for the gid family below. */
int setuid(uid_t uid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setuid(uid);
        if (v_euid == 0) {
                v_ruid = v_suid = v_euid = v_fsuid = uid;
                return 0;
        }
        if (uid != v_ruid && uid != v_euid && uid != v_suid) {
                errno = EPERM;
                return -1;
        }
        v_euid = v_fsuid = uid;
        return 0;
}

int setgid(gid_t gid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setgid(gid);
        if (v_egid == 0) {
                v_rgid = v_sgid = v_egid = v_fsgid = gid;
                return 0;
        }
        if (gid != v_rgid && gid != v_egid && gid != v_sgid) {
                errno = EPERM;
                return -1;
        }
        v_egid = v_fsgid = gid;
        return 0;
}

int seteuid(uid_t euid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_seteuid(euid);
        if (v_euid != 0 && euid != v_ruid && euid != v_euid &&
            euid != v_suid) {
                errno = EPERM;
                return -1;
        }
        v_euid = v_fsuid = euid;
        return 0;
}

int setegid(gid_t egid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setegid(egid);
        if (v_egid != 0 && egid != v_rgid && egid != v_egid &&
            egid != v_sgid) {
                errno = EPERM;
                return -1;
        }
        v_egid = v_fsgid = egid;
        return 0;
}

int setreuid(uid_t ruid, uid_t euid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setreuid(ruid, euid);
        if (v_euid != 0) {
                if (ruid != (uid_t)-1 && ruid != v_ruid &&
                    ruid != v_euid) {
                        errno = EPERM;
                        return -1;
                }
                if (euid != (uid_t)-1 && euid != v_ruid &&
                    euid != v_euid && euid != v_suid) {
                        errno = EPERM;
                        return -1;
                }
        }
        if (ruid != (uid_t)-1)
                v_ruid = ruid;
        if (euid != (uid_t)-1)
                v_euid = euid;
        if (v_ruid == v_euid)
                v_suid = v_ruid;
        v_fsuid = v_euid;
        return 0;
}

int setregid(gid_t rgid, gid_t egid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setregid(rgid, egid);
        if (v_egid != 0) {
                if (rgid != (gid_t)-1 && rgid != v_rgid &&
                    rgid != v_egid) {
                        errno = EPERM;
                        return -1;
                }
                if (egid != (gid_t)-1 && egid != v_rgid &&
                    egid != v_egid && egid != v_sgid) {
                        errno = EPERM;
                        return -1;
                }
        }
        if (rgid != (gid_t)-1)
                v_rgid = rgid;
        if (egid != (gid_t)-1)
                v_egid = egid;
        if (v_rgid == v_egid)
                v_sgid = v_rgid;
        v_fsgid = v_egid;
        return 0;
}

int setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setresuid(ruid, euid, suid);
        if (v_euid != 0) {
                if (ruid != (uid_t)-1 && ruid != v_ruid &&
                    ruid != v_euid && ruid != v_suid) {
                        errno = EPERM;
                        return -1;
                }
                if (euid != (uid_t)-1 && euid != v_ruid &&
                    euid != v_euid && euid != v_suid) {
                        errno = EPERM;
                        return -1;
                }
                if (suid != (uid_t)-1 && suid != v_ruid &&
                    suid != v_euid && suid != v_suid) {
                        errno = EPERM;
                        return -1;
                }
        }
        if (ruid != (uid_t)-1)
                v_ruid = ruid;
        if (euid != (uid_t)-1)
                v_euid = euid;
        if (suid != (uid_t)-1)
                v_suid = suid;
        v_fsuid = v_euid;
        return 0;
}

int setresgid(gid_t rgid, gid_t egid, gid_t sgid)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setresgid(rgid, egid, sgid);
        if (v_egid != 0) {
                if (rgid != (gid_t)-1 && rgid != v_rgid &&
                    rgid != v_egid && rgid != v_sgid) {
                        errno = EPERM;
                        return -1;
                }
                if (egid != (gid_t)-1 && egid != v_rgid &&
                    egid != v_egid && egid != v_sgid) {
                        errno = EPERM;
                        return -1;
                }
                if (sgid != (gid_t)-1 && sgid != v_rgid &&
                    sgid != v_egid && sgid != v_sgid) {
                        errno = EPERM;
                        return -1;
                }
        }
        if (rgid != (gid_t)-1)
                v_rgid = rgid;
        if (egid != (gid_t)-1)
                v_egid = egid;
        if (sgid != (gid_t)-1)
                v_sgid = sgid;
        v_fsgid = v_egid;
        return 0;
}

/* setfsuid(2)/setfsgid(2) return the PREVIOUS fs id and have no error
 * return; 0/-1 mean "set to that literal id" here (man 2 setfsuid). */
int setfsuid(uid_t fsuid)
{
        uid_t old;

        init_real_all_once();
        if (!g_fake_id0)
                return real_setfsuid(fsuid);
        old = v_fsuid;
        v_fsuid = fsuid;
        return (int)old;
}

int setfsgid(gid_t fsgid)
{
        gid_t old;

        init_real_all_once();
        if (!g_fake_id0)
                return real_setfsgid(fsgid);
        old = v_fsgid;
        v_fsgid = fsgid;
        return (int)old;
}

/* Supplementary groups: a fake-root container has none, like proot's
 * fake_id0 ("need to really emulate", src/extension/fake_id0).  A
 * no-op setgroups() is what keeps apt(8) dropping to its _apt sandbox
 * user alive; a zero-answer getgroups() is what id(1) prints. */
int setgroups(size_t size, const gid_t *list)
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_setgroups(size, list);
        (void)size;
        (void)list;
        return 0;
}

int getgroups(int size, gid_t list[])
{
        init_real_all_once();
        if (!g_fake_id0)
                return real_getgroups(size, list);
        if (size < 0) {
                errno = EINVAL;
                return -1;
        }
        return 0;               /* no supplementary groups to report */
}

/* ------------------------------------------------------------------ */
/* NSS: passwd / group / shadow served from the guest rootfs           */
/* ------------------------------------------------------------------ */
/* musl's __getpw_a()/__getgr_a() and glibc's nss_files (inside libc.so
 * since 2.34, via the internal __nss_files_fopen) open /etc/passwd,
 * /etc/group and /etc/shadow through calls that never cross the PLT,
 * so the path translation above cannot reach them.  On an Android
 * host -- no /etc/passwd at all -- whoami reported "unknown uid 0"
 * and id printed bare numbers, while `cat /etc/passwd` showed the
 * guest copy just fine.  fakechroot works around the same problem by
 * wrapping the high-level query entry points; the same approach fits
 * both libc families here: these hooks parse the GUEST copies directly
 * (files-only semantics, which is all a container has).  When the
 * rootfs carries no such file, every hook delegates to the real libc
 * so the host behavior stays available.  */

/* Read a whole small guest file (rootfs-relative) into a malloc'd,
 * NUL-terminated buffer.  NULL when absent or unreadable. */
static char *read_guest_file(const char *guest_path, size_t *out_len)
{
        char xbuf[PATH_MAX];
        const char *host = xlate(xbuf, sizeof(xbuf), guest_path);
        int fd = real_open(host, O_RDONLY | O_CLOEXEC);
        char *data = NULL, *nb;
        size_t cap = 0, len = 0;
        ssize_t r;

        if (fd < 0)
                return NULL;
        for (;;) {
                if (len + 2 > cap) {
                        cap = cap ? cap * 2 : 8192;
                        nb = realloc(data, cap);
                        if (nb == NULL) {
                                free(data);
                                close(fd);
                                return NULL;
                        }
                        data = nb;
                }
                r = read(fd, data + len, cap - len - 1);
                if (r < 0) {
                        if (errno == EINTR)
                                continue;
                        free(data);
                        close(fd);
                        return NULL;
                }
                if (r == 0)
                        break;
                len += (size_t)r;
                if (len > (1u << 20)) {      /* sanity cap: 1 MiB */
                        free(data);
                        close(fd);
                        return NULL;
                }
        }
        close(fd);
        data[len] = '\0';
        if (out_len != NULL)
                *out_len = len;
        return data;
}

/* Next line of a mutable in-memory file image, NUL-terminated in
 * place (CR stripped).  NULL at the end. */
static char *next_line(char **pp, char *end)
{
        char *p = *pp, *q;
        size_t l;

        if (p >= end)
                return NULL;
        q = memchr(p, '\n', (size_t)(end - p));
        if (q != NULL) {
                *q = '\0';
                *pp = q + 1;
        } else {
                *pp = end;
        }
        l = strlen(p);
        while (l > 0 && p[l - 1] == '\r')
                p[--l] = '\0';
        return p;
}

/* String packer for the _r entry points: strings are copied into the
 * caller's buffer (pointer-aligned, like glibc does) in two passes,
 * a counting pass with buf == NULL first. */
struct packer {
        char   *buf;
        size_t cap, len;
        int    overflow;
};

static void pk_reset(struct packer *pk, char *buf, size_t cap)
{
        pk->buf = buf;
        pk->cap = cap;
        pk->len = 0;
        pk->overflow = 0;
}

static char *pk_put(struct packer *pk, const char *s)
{
        size_t l = strlen(s) + 1;
        size_t pad = (-(pk->len)) & 7;   /* align to pointer width */
        char *ret;

        if (pk->buf != NULL) {
                if (pk->len + pad + l > pk->cap) {
                        pk->overflow = 1;
                        return NULL;
                }
                memset(pk->buf + pk->len, 0, pad);
                memcpy(pk->buf + pk->len + pad, s, l);
                ret = pk->buf + pk->len + pad;
        } else {
                ret = NULL;
        }
        pk->len += pad + l;
        return ret;
}

/* pointer array goes into the same caller buffer, after the strings */
static char **pk_put_ptrarray(struct packer *pk, char **items, int n)
{
        size_t pad = (-(pk->len)) & 7;
        size_t asz = ((size_t)n + 1) * sizeof(char *);
        char **arr, *ret;
        int i;

        if (pk->buf != NULL) {
                if (pk->len + pad + asz > pk->cap) {
                        pk->overflow = 1;
                        return NULL;
                }
                memset(pk->buf + pk->len, 0, pad);
                arr = (char **)(pk->buf + pk->len + pad);
                for (i = 0; i < n; i++)
                        arr[i] = items[i];
                arr[n] = NULL;
                ret = (char *)arr;
        } else {
                ret = NULL;
        }
        pk->len += pad + asz;
        return (char **)ret;
}

/* Number fields of passwd/group/shadow/resolv.conf/services parsed
 * via shield_parse_dec(): strtol()/strtoul()/atol() must not appear
 * here, glibc >= 2.38 headers redirect them to __isoc23_strtol
 * (GLIBC_2.38) on GCC >= 14 regardless of -std, and a shim carrying
 * those versioned references cannot load in an Ubuntu 22.04 /
 * Debian 12 guest. */
static int parse_long_field(const char *s, long *out)
{
        const char *p = s;
        long v;

        if (*s == '\0') {            /* empty numeric field = unset */
                *out = -1;
                return 0;
        }
        v = shield_parse_dec(&p);
        if (*p != '\0')
                return -1;
        *out = v;
        return 0;
}

static int parse_id_field(const char *s, unsigned *out)
{
        const char *p = s;
        long v;

        v = shield_parse_dec(&p);
        if (p == s || *p != '\0' || v < 0)
                return -1;
        *out = (unsigned)v;
        return 0;
}

/* Does the guest rootfs carry this file?  0 = yes, -1 = no. */
static int guest_file_present(const char *guest_path)
{
        char xbuf[PATH_MAX];
        const char *host = xlate(xbuf, sizeof(xbuf), guest_path);
        int fd = real_open(host, O_RDONLY | O_CLOEXEC);

        if (fd < 0)
                return -1;
        close(fd);
        return 0;
}

/* ---- passwd ------------------------------------------------------ */

/* Split a passwd line "name:pw:uid:gid:gecos:dir:shell" in place. */
static int pw_split(char *line, char *f[7])
{
        int i;

        for (i = 0; i < 6; i++) {
                char *c = strchr(line, ':');

                if (c == NULL)
                        return -1;
                f[i] = line;
                *c = '\0';
                line = c + 1;
        }
        f[6] = line;                 /* shell: rest of the line */
        return 0;
}

/* Pack a split passwd entry into pw/buf.  ERANGE when too small. */
static int pw_pack(char *f[7], unsigned uid, unsigned gid,
                   struct passwd *pw, char *buf, size_t buflen)
{
        struct packer pk;

        pk_reset(&pk, NULL, 0);
        pk_put(&pk, f[0]);
        pk_put(&pk, f[1]);
        pk_put(&pk, f[4]);
        pk_put(&pk, f[5]);
        pk_put(&pk, f[6]);
        if (buf != NULL) {
                if (pk.len > buflen)
                        return ERANGE;
                pk_reset(&pk, buf, buflen);
                pw->pw_name   = pk_put(&pk, f[0]);
                pw->pw_passwd = pk_put(&pk, f[1]);
                pw->pw_gecos   = pk_put(&pk, f[4]);
                pw->pw_dir     = pk_put(&pk, f[5]);
                pw->pw_shell   = pk_put(&pk, f[6]);
        }
        pw->pw_uid = (uid_t)uid;
        pw->pw_gid = (gid_t)gid;
        return 0;
}

/* Iterate the guest /etc/passwd looking for @name (by_name) or @uid.
 * Returns 0 with *result set (found) or *result NULL (not found), or
 * -1 when the rootfs has no /etc/passwd (caller should delegate). */
static int pw_lookup(int by_name, const char *name, uid_t uid,
                     struct passwd *pw, char *buf, size_t buflen,
                     struct passwd **result)
{
        char *data, *p, *end, *line, *f[7];
        size_t len = 0;
        unsigned u, g;

        *result = NULL;
        if ((data = read_guest_file("/etc/passwd", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                if (line[0] == '\0' || line[0] == '#' ||
                    line[0] == '+' || line[0] == '-')
                        continue;    /* empty, comment, NIS compat */
                if (pw_split(line, f) != 0)
                        continue;
                if (parse_id_field(f[2], &u) != 0 ||
                    parse_id_field(f[3], &g) != 0)
                        continue;
                if (by_name ? strcmp(f[0], name) == 0
                            : (uid_t)u == uid) {
                        int rc = pw_pack(f, u, g, pw, buf, buflen);

                        free(data);
                        if (rc == 0)
                                *result = pw;
                        return rc;   /* 0 or ERANGE */
                }
        }
        free(data);
        return 0;
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buf,
               size_t buflen, struct passwd **result)
{
        int rc;

        init_real_all_once();
        if (name == NULL || buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        rc = pw_lookup(1, name, 0, pwd, buf, buflen, result);
        if (rc == -1)
                return real_getpwnam_r(name, pwd, buf, buflen, result);
        return rc;
}

int getpwuid_r(uid_t uid, struct passwd *pwd, char *buf,
               size_t buflen, struct passwd **result)
{
        int rc;

        init_real_all_once();
        if (buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        rc = pw_lookup(0, NULL, uid, pwd, buf, buflen, result);
        if (rc == -1)
                return real_getpwuid_r(uid, pwd, buf, buflen, result);
        return rc;
}

struct passwd *getpwnam(const char *name)
{
        static __thread struct passwd pw;
        static __thread char buf[8192];
        struct passwd *result = NULL;

        init_real_all_once();
        if (name == NULL)
                return NULL;
        if (pw_lookup(1, name, 0, &pw, buf, sizeof(buf), &result) == -1)
                return real_getpwnam(name);
        return result;
}

struct passwd *getpwuid(uid_t uid)
{
        static __thread struct passwd pw;
        static __thread char buf[8192];
        struct passwd *result = NULL;

        init_real_all_once();
        if (pw_lookup(0, NULL, uid, &pw, buf, sizeof(buf), &result) == -1)
                return real_getpwuid(uid);
        return result;
}

/* ---- passwd iteration -------------------------------------------- */

static __thread struct {
        char   *data;
        size_t len, off;
        int    delegated;           /* no guest file: real libc iterates */
} pw_it;

static void pw_it_free(void)
{
        free(pw_it.data);
        pw_it.data = NULL;
        pw_it.len = pw_it.off = 0;
}

struct passwd *getpwent(void)
{
        static __thread struct passwd pw;
        static __thread char buf[8192];
        char *line, *f[7], *end;
        unsigned u, g;

        init_real_all_once();
        if (pw_it.delegated)
                return real_getpwent();
        if (pw_it.data == NULL) {
                if ((pw_it.data = read_guest_file("/etc/passwd",
                                                  &pw_it.len)) == NULL) {
                        pw_it.delegated = 1;
                        return real_getpwent();
                }
                pw_it.off = 0;
        }
        end = pw_it.data + pw_it.len;
        while (pw_it.off < pw_it.len) {
                char *p = pw_it.data + pw_it.off;

                if ((line = next_line(&p, end)) == NULL)
                        break;
                pw_it.off = (size_t)(p - pw_it.data);
                if (line[0] == '\0' || line[0] == '#' ||
                    line[0] == '+' || line[0] == '-')
                        continue;
                if (pw_split(line, f) != 0)
                        continue;
                if (parse_id_field(f[2], &u) != 0 ||
                    parse_id_field(f[3], &g) != 0)
                        continue;
                if (pw_pack(f, u, g, &pw, buf, sizeof(buf)) == 0)
                        return &pw;
        }
        return NULL;
}

void setpwent(void)
{
        init_real_all_once();
        if (pw_it.data != NULL || !pw_it.delegated) {
                pw_it_free();
                return;
        }
        real_setpwent();
}

void endpwent(void)
{
        init_real_all_once();
        pw_it_free();
        if (pw_it.delegated)
                real_endpwent();
        pw_it.delegated = 0;
}

/* ---- group ------------------------------------------------------- */

/* Split a group line "name:pw:gid:member,member,..." in place. */
static int gr_split(char *line, char *f[4])
{
        int i;

        for (i = 0; i < 3; i++) {
                char *c = strchr(line, ':');

                if (c == NULL)
                        return -1;
                f[i] = line;
                *c = '\0';
                line = c + 1;
        }
        f[3] = line;
        return 0;
}

#define GR_MEMMAX 256

static int gr_pack(char *f[4], unsigned gid, char **members, int nmembers,
                   struct group *gr, char *buf, size_t buflen)
{
        struct packer pk;
        int i;

        pk_reset(&pk, NULL, 0);
        pk_put(&pk, f[0]);
        pk_put(&pk, f[1]);
        for (i = 0; i < nmembers; i++)
                pk_put(&pk, members[i]);
        pk_put_ptrarray(&pk, members, nmembers);
        if (buf != NULL) {
                if (pk.len > buflen)
                        return ERANGE;
                pk_reset(&pk, buf, buflen);
                gr->gr_name = pk_put(&pk, f[0]);
                gr->gr_passwd = pk_put(&pk, f[1]);
                for (i = 0; i < nmembers; i++)
                        members[i] = pk_put(&pk, members[i]);
                gr->gr_mem = pk_put_ptrarray(&pk, members, nmembers);
        }
        gr->gr_gid = (gid_t)gid;
        return 0;
}

/* Split the comma-separated member field in place; returns the count. */
static int gr_split_members(char *field, char **members, int max)
{
        int n = 0;
        char *p = field;

        while (*p != '\0' && n < max) {
                char *c = strchr(p, ',');

                if (c != NULL)
                        *c = '\0';
                if (*p != '\0')          /* skip empty members */
                        members[n++] = p;
                if (c == NULL)
                        break;
                p = c + 1;
        }
        return n;
}

static int gr_lookup(int by_name, const char *name, gid_t gid,
                     struct group *gr, char *buf, size_t buflen,
                     struct group **result)
{
        char *data, *p, *end, *line, *f[4];
        char *members[GR_MEMMAX];
        size_t len = 0;
        unsigned g;
        int nm;

        *result = NULL;
        if ((data = read_guest_file("/etc/group", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                if (line[0] == '\0' || line[0] == '#' ||
                    line[0] == '+' || line[0] == '-')
                        continue;
                if (gr_split(line, f) != 0)
                        continue;
                if (parse_id_field(f[2], &g) != 0)
                        continue;
                if (by_name ? strcmp(f[0], name) == 0 : (gid_t)g == gid) {
                        nm = gr_split_members(f[3], members, GR_MEMMAX);
                        { int rc = gr_pack(f, g, members, nm, gr,
                                           buf, buflen);
                          free(data);
                          if (rc == 0)
                                *result = gr;
                          return rc; }
                }
        }
        free(data);
        return 0;
}

int getgrnam_r(const char *name, struct group *grp, char *buf,
               size_t buflen, struct group **result)
{
        int rc;

        init_real_all_once();
        if (name == NULL || buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        rc = gr_lookup(1, name, 0, grp, buf, buflen, result);
        if (rc == -1)
                return real_getgrnam_r(name, grp, buf, buflen, result);
        return rc;
}

int getgrgid_r(gid_t gid, struct group *grp, char *buf,
               size_t buflen, struct group **result)
{
        int rc;

        init_real_all_once();
        if (buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        rc = gr_lookup(0, NULL, gid, grp, buf, buflen, result);
        if (rc == -1)
                return real_getgrgid_r(gid, grp, buf, buflen, result);
        return rc;
}

struct group *getgrnam(const char *name)
{
        static __thread struct group gr;
        static __thread char buf[16384];
        struct group *result = NULL;

        init_real_all_once();
        if (name == NULL)
                return NULL;
        if (gr_lookup(1, name, 0, &gr, buf, sizeof(buf), &result) == -1)
                return real_getgrnam(name);
        return result;
}

struct group *getgrgid(gid_t gid)
{
        static __thread struct group gr;
        static __thread char buf[16384];
        struct group *result = NULL;

        init_real_all_once();
        if (gr_lookup(0, NULL, gid, &gr, buf, sizeof(buf), &result) == -1)
                return real_getgrgid(gid);
        return result;
}

/* ---- group iteration --------------------------------------------- */

static __thread struct {
        char   *data;
        size_t len, off;
        int    delegated;
} gr_it;

static void gr_it_free(void)
{
        free(gr_it.data);
        gr_it.data = NULL;
        gr_it.len = gr_it.off = 0;
}

struct group *getgrent(void)
{
        static __thread struct group gr;
        static __thread char buf[16384];
        char *line, *f[4], *end;
        char *members[GR_MEMMAX];
        unsigned g;
        int nm;

        init_real_all_once();
        if (gr_it.delegated)
                return real_getgrent();
        if (gr_it.data == NULL) {
                if ((gr_it.data = read_guest_file("/etc/group",
                                                   &gr_it.len)) == NULL) {
                        gr_it.delegated = 1;
                        return real_getgrent();
                }
                gr_it.off = 0;
        }
        end = gr_it.data + gr_it.len;
        while (gr_it.off < gr_it.len) {
                char *p = gr_it.data + gr_it.off;

                if ((line = next_line(&p, end)) == NULL)
                        break;
                gr_it.off = (size_t)(p - gr_it.data);
                if (line[0] == '\0' || line[0] == '#' ||
                    line[0] == '+' || line[0] == '-')
                        continue;
                if (gr_split(line, f) != 0)
                        continue;
                if (parse_id_field(f[2], &g) != 0)
                        continue;
                nm = gr_split_members(f[3], members, GR_MEMMAX);
                if (gr_pack(f, g, members, nm, &gr, buf, sizeof(buf)) == 0)
                        return &gr;
        }
        return NULL;
}

void setgrent(void)
{
        init_real_all_once();
        if (gr_it.data != NULL || !gr_it.delegated) {
                gr_it_free();
                return;
        }
        real_setgrent();
}

void endgrent(void)
{
        init_real_all_once();
        gr_it_free();
        if (gr_it.delegated)
                real_endgrent();
        gr_it.delegated = 0;
}

/* ---- group membership -------------------------------------------- */

int getgrouplist(const char *user, gid_t group, gid_t *groups, int *ngroups)
{
        char *data, *p, *end, *line, *f[4];
        char *members[GR_MEMMAX];
        gid_t need[512];
        size_t len = 0;
        unsigned g;
        int n = 0, nm, i, j;
        struct passwd *pw;
        gid_t primary;
        int seen_primary = 0;

        init_real_all_once();
        if (user == NULL || ngroups == NULL) {
                errno = EINVAL;
                return -1;
        }
        if ((pw = getpwnam(user)) != NULL) {
                primary = pw->pw_gid;
                seen_primary = 1;
        } else {
                primary = group;
        }
        if ((data = read_guest_file("/etc/group", &len)) == NULL) {
                /* no guest group file: host semantics */
                if (real_getgrouplist == NULL)
                        return -1;
                return real_getgrouplist(user, group, groups, ngroups);
        }
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL && n < 512) {
                if (line[0] == '\0' || line[0] == '#' ||
                    line[0] == '+' || line[0] == '-')
                        continue;
                if (gr_split(line, f) != 0)
                        continue;
                if (parse_id_field(f[2], &g) != 0)
                        continue;
                nm = gr_split_members(f[3], members, GR_MEMMAX);
                for (i = 0; i < nm; i++) {
                        if (strcmp(members[i], user) == 0)
                                break;
                }
                if (i < nm || (seen_primary && (gid_t)g == primary)) {
                        for (j = 0; j < n; j++)
                                if (need[j] == (gid_t)g)
                                        break;   /* dedup */
                        if (j == n)
                                need[n++] = (gid_t)g;
                }
        }
        free(data);
        /* the primary group comes first, even when the user is not
         * listed as a member anywhere */
        for (j = 0; j < n; j++)
                if (need[j] == primary)
                        break;
        if (j == n && n < 512)
                need[n++] = primary;
        if (groups == NULL || *ngroups < n) {
                *ngroups = n;
                return -1;
        }
        for (j = 0; j < n; j++)
                groups[j] = need[j];
        *ngroups = n;
        return n;
}

int initgroups(const char *user, gid_t group)
{
        init_real_all_once();
        /* no root on the host: faking success is what a container
         * without a real setgroups(2) provides; delegate when the
         * guest carries no group file (host semantics). */
        if (guest_file_present("/etc/group") == 0)
                return 0;
        return real_initgroups(user, group);
}

/* ---- shadow ------------------------------------------------------- */

static int sp_split(char *line, char *f[9])
{
        int i;

        for (i = 0; i < 8; i++) {
                char *c = strchr(line, ':');

                if (c == NULL)
                        return -1;
                f[i] = line;
                *c = '\0';
                line = c + 1;
        }
        f[8] = line;
        return 0;
}

static int sp_pack(char *f[9], struct spwd *sp, char *buf, size_t buflen)
{
        struct packer pk;

        pk_reset(&pk, NULL, 0);
        pk_put(&pk, f[0]);
        pk_put(&pk, f[1]);
        if (buf != NULL) {
                if (pk.len > buflen)
                        return ERANGE;
                pk_reset(&pk, buf, buflen);
                sp->sp_namp = pk_put(&pk, f[0]);
                sp->sp_pwdp = pk_put(&pk, f[1]);
        }
        if (parse_long_field(f[2], &sp->sp_lstchg) != 0 ||
            parse_long_field(f[3], &sp->sp_min) != 0 ||
            parse_long_field(f[4], &sp->sp_max) != 0 ||
            parse_long_field(f[5], &sp->sp_warn) != 0 ||
            parse_long_field(f[6], &sp->sp_inact) != 0 ||
            parse_long_field(f[7], &sp->sp_expire) != 0)
                return -1;
        if (f[8][0] == '\0') {
                sp->sp_flag = (unsigned long)-1;
        } else {
                const char *p = f[8];
                long v = shield_parse_dec(&p);

                if (*p != '\0')
                        return -1;
                sp->sp_flag = (unsigned long)v;
        }
        return 0;
}

static int sp_lookup(const char *name, struct spwd *sp,
                     char *buf, size_t buflen, struct spwd **result)
{
        char *data, *p, *end, *line, *f[9];
        size_t len = 0;

        *result = NULL;
        if ((data = read_guest_file("/etc/shadow", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                if (line[0] == '\0' || line[0] == '#' ||
                    line[0] == '+' || line[0] == '-')
                        continue;
                if (sp_split(line, f) != 0)
                        continue;
                if (strcmp(f[0], name) == 0) {
                        int rc = sp_pack(f, sp, buf, buflen);

                        free(data);
                        if (rc == 0)
                                *result = sp;
                        return rc == -1 ? 0 : rc;   /* bad line = miss */
                }
        }
        free(data);
        return 0;
}

int getspnam_r(const char *name, struct spwd *sp, char *buf,
               size_t buflen, struct spwd **result)
{
        int rc;

        init_real_all_once();
        if (name == NULL || buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        rc = sp_lookup(name, sp, buf, buflen, result);
        if (rc == -1)
                return real_getspnam_r(name, sp, buf, buflen, result);
        return rc;
}

struct spwd *getspnam(const char *name)
{
        static __thread struct spwd sp;
        static __thread char buf[8192];
        struct spwd *result = NULL;

        init_real_all_once();
        if (name == NULL)
                return NULL;
        if (sp_lookup(name, &sp, buf, sizeof(buf), &result) == -1)
                return real_getspnam(name);
        return result;
}

/* glibc-only _r iterators over passwd/group; musl apps use the plain
 * entry points.  The libc-internal iteration cannot be shared with
 * the plain hooks above (they own the file image), so each call packs
 * the current entry into the caller's buffer through the lookup path. */
#ifdef __GLIBC__

int getpwent_r(struct passwd *pwbuf, char *buf, size_t buflen,
               struct passwd **pwbufp)
{
        struct passwd *res;
        int rc;

        init_real_all_once();
        if (pwbuf == NULL || buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        res = getpwent();
        if (res == NULL) {
                *pwbufp = NULL;
                return ENOENT;
        }
        /* getpwent packs into its thread-static buffer; copy out into
         * the caller's via the _r path */
        rc = pw_lookup(1, res->pw_name, 0, pwbuf, buf, buflen, pwbufp);
        if (rc == 0 && *pwbufp == NULL)
                return ENOENT;
        return rc;
}

int getgrent_r(struct group *grbuf, char *buf, size_t buflen,
               struct group **grbufp)
{
        struct group *res;
        int rc;

        init_real_all_once();
        if (grbuf == NULL || buf == NULL) {
                errno = EINVAL;
                return EINVAL;
        }
        res = getgrent();
        if (res == NULL) {
                *grbufp = NULL;
                return ENOENT;
        }
        rc = gr_lookup(1, res->gr_name, 0, grbuf, buf, buflen, grbufp);
        if (rc == 0 && *grbufp == NULL)
                return ENOENT;
        return rc;
}
#endif /* __GLIBC__ */

/* ------------------------------------------------------------------ */
/* resolver: getaddrinfo family served from the guest rootfs          */
/* ------------------------------------------------------------------ */
/* The same internal-opens problem as NSS, on the network side: glibc
 * (res_ninit inside libc.so) and musl (__lookup_name) read
 * /etc/resolv.conf, /etc/hosts and /etc/services through calls that
 * never cross the PLT.  On an Android host -- no /etc/resolv.conf --
 * glibc falls back to the 127.0.0.1 nameserver and musl configures
 * zero nameservers, so apt reported "Temporary failure in name
 * resolution" and apk "DNS: transient error", while nslookup-type
 * tools that parse resolv.conf themselves (busybox, BIND -- through
 * the hooked fopen) kept working.  These hooks implement the public
 * entry points against the GUEST copies of those files: hosts and
 * services lookups first, then DNS over UDP with a TCP fallback,
 * musl-style (query every nameserver in parallel, first answer
 * wins), honoring search/ndots/timeout/attempts.  Delegates to the
 * real libc when the lookup cannot be served from the rootfs.  */

#define RSLV_NS_MAX     8
#define RSLV_SEARCH_MAX 8
#define RSLV_SEARCH_LEN 128
#define RSLV_ADDR_MAX   32

struct rslv {
        struct sockaddr_storage ns[RSLV_NS_MAX];
        int    n_ns;
        char   search[RSLV_SEARCH_MAX][RSLV_SEARCH_LEN];
        int    n_search;
        int    ndots, timeout, attempts;
};

static void rslv_defaults(struct rslv *r)
{
        r->n_ns = 0;
        r->n_search = 0;
        r->ndots = 1;
        r->timeout = 3;
        r->attempts = 2;
}

/* Parse the guest /etc/resolv.conf; 0 = ok, -1 = absent. */
static int rslv_load(struct rslv *r)
{
        char *data, *p, *end, *line, *save;
        size_t len = 0;
        int i;

        rslv_defaults(r);
        if ((data = read_guest_file("/etc/resolv.conf", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                char *c = strchr(line, '#');

                if (c != NULL)
                        *c = '\0';
                if (strncmp(line, "nameserver", 10) == 0 &&
                    (line[10] == ' ' || line[10] == '\t')) {
                        char *val = line + 10 + strspn(line + 10, " \t");
                        struct sockaddr_in *n4;
                        struct sockaddr_in6 *n6;

                        if (r->n_ns >= RSLV_NS_MAX)
                                continue;
                        n4 = (struct sockaddr_in *)
                                        &r->ns[r->n_ns];
                        n6 = (struct sockaddr_in6 *)
                                        &r->ns[r->n_ns];
                        memset(n4, 0, sizeof(*n4));
                        if (inet_pton(AF_INET, val, &n4->sin_addr) == 1) {
                                n4->sin_family = AF_INET;
                                n4->sin_port = htons(53);
                                r->n_ns++;
                        } else if (inet_pton(AF_INET6, val,
                                            &n6->sin6_addr) == 1) {
                                n6->sin6_family = AF_INET6;
                                n6->sin6_port = htons(53);
                                r->n_ns++;
                        }
                } else if (strncmp(line, "search", 6) == 0 &&
                           (line[6] == ' ' || line[6] == '\t')) {
                        char *val = line + 6;

                        for (i = 0; i < RSLV_SEARCH_MAX; i++) {
                                char *tok = strtok_r(i == 0 ? val : NULL,
                                                     " \t", &save);

                                if (tok == NULL)
                                        break;
                                snprintf(r->search[r->n_search],
                                         RSLV_SEARCH_LEN, "%s", tok);
                                if (++r->n_search >= RSLV_SEARCH_MAX)
                                        break;
                        }
                } else if (strncmp(line, "domain", 6) == 0 &&
                           (line[6] == ' ' || line[6] == '\t')) {
                        char *val = line + 6 + strspn(line + 6, " \t");

                        if (r->n_search == 0 && val[0] != '\0')
                                snprintf(r->search[r->n_search++],
                                         RSLV_SEARCH_LEN, "%s", val);
                } else if (strncmp(line, "options", 7) == 0) {
                        char *val = line + 7;

                        for (i = 0; i < 8; i++) {
                                char *tok = strtok_r(i == 0 ? val : NULL,
                                                     " \t", &save);
                                char *eq;
                                const char *vp;
                                long v;

                                if (tok == NULL)
                                        break;
                                eq = strchr(tok, ':');
                                if (eq == NULL)
                                        continue;
                                vp = eq + 1;
                                v = shield_parse_dec(&vp);
                                if (strncmp(tok, "ndots:", 6) == 0)
                                        r->ndots = (int)v;
                                else if (strncmp(tok, "timeout:", 8) == 0)
                                        r->timeout = (int)v;
                                else if (strncmp(tok, "attempts:", 9) == 0)
                                        r->attempts = (int)v;
                        }
                }
        }
        free(data);
        if (r->ndots < 0)   r->ndots = 0;
        if (r->ndots > 15)  r->ndots = 15;
        if (r->timeout < 1) r->timeout = 1;
        if (r->timeout > 60) r->timeout = 60;
        if (r->attempts < 1) r->attempts = 1;
        if (r->attempts > 8) r->attempts = 8;
        return 0;
}

/* ---- hosts file --------------------------------------------------- */

/* Look up @name in the guest /etc/hosts.  Fills a4/a6 (address arrays
 * of RSLV_ADDR_MAX entries) and optionally the canonical name.
 * Returns the number of addresses found, or -1 when the file is
 * absent (the caller falls back to DNS/real libc). */
static int hosts_lookup(const char *name, int want4, int want6,
                        unsigned char *a4, int *n4,
                        unsigned char *a6, int *n6,
                        char *canon, size_t canonsz)
{
        char *data, *p, *end, *line;
        size_t len = 0;
        int found = 0, seen_canon = 0;

        *n4 = *n6 = 0;
        if (canon != NULL)
                canon[0] = '\0';
        if ((data = read_guest_file("/etc/hosts", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                char *sp = line, *tok, *save;
                struct in_addr v4;
                struct in6_addr v6;
                int is_v4 = 0, matched = 0, first = 1;

                { char *c = strchr(line, '#');
                  if (c != NULL) *c = '\0'; }
                tok = strtok_r(sp, " \t", &save);
                if (tok == NULL)
                        continue;
                if (inet_pton(AF_INET, tok, &v4) == 1)
                        is_v4 = 1;
                else if (inet_pton(AF_INET6, tok, &v6) != 1)
                        continue;
                while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
                        if (strcasecmp(tok, name) == 0)
                                matched = 1;
                        if (first && canon != NULL && !seen_canon &&
                            canonsz > 0) {
                                snprintf(canon, canonsz, "%s", tok);
                                seen_canon = 1;
                        }
                        first = 0;
                }
                if (!matched)
                        continue;
                if (is_v4 && want4 && *n4 < RSLV_ADDR_MAX) {
                        memcpy(a4 + (size_t)(*n4)++ * 4, &v4, 4);
                        found++;
                } else if (!is_v4 && want6 && *n6 < RSLV_ADDR_MAX) {
                        memcpy(a6 + (size_t)(*n6)++ * 16, &v6, 16);
                        found++;
                }
        }
        free(data);
        return found;
}

/* Reverse lookup: address -> names from /etc/hosts. */
static int hosts_lookup_addr(const struct sockaddr *sa, socklen_t salen,
                             char *host, size_t hostsz)
{
        char *data, *p, *end, *line;
        size_t len = 0;
        char want[64];
        int found = 0;

        host[0] = '\0';
        if (sa->sa_family == AF_INET) {
                struct sockaddr_in *s4 = (struct sockaddr_in *)sa;

                if (inet_ntop(AF_INET, &s4->sin_addr, want,
                              sizeof(want)) == NULL)
                        return 0;
        } else if (sa->sa_family == AF_INET6) {
                struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)sa;

                if (inet_ntop(AF_INET6, &s6->sin6_addr, want,
                              sizeof(want)) == NULL)
                        return 0;
        } else {
                return 0;
        }
        (void)salen;
        if ((data = read_guest_file("/etc/hosts", &len)) == NULL)
                return 0;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL && !found) {
                char *save, *tok, *first;

                { char *c = strchr(line, '#');
                  if (c != NULL) *c = '\0'; }
                first = strtok_r(line, " \t", &save);
                if (first == NULL || strcmp(first, want) != 0)
                        continue;
                tok = strtok_r(NULL, " \t", &save);
                if (tok != NULL) {
                        snprintf(host, hostsz, "%s", tok);
                        found = 1;
                }
        }
        free(data);
        return found;
}

/* ---- services ----------------------------------------------------- */

/* Resolve the service: numeric ports pass through, names come from
 * the guest /etc/services (tcp/udp per socktype).  Returns 0 with
 * *port set, or -1. */
static int service_port(const char *service, int socktype, int *port)
{
        char *data, *p, *end, *line, *save, *tok, *first, *slash;
        size_t len = 0;
        long v;
        const char *vp;
        const char *proto = NULL;

        if (service == NULL)
                return -1;
        if (socktype == SOCK_STREAM)      proto = "tcp";
        else if (socktype == SOCK_DGRAM)  proto = "udp";
        vp = service;
        v = shield_parse_dec(&vp);
        if (*service != '\0' && *vp == '\0' && v >= 0 && v <= 65535) {
                *port = (int)v;
                return 0;
        }
        if ((data = read_guest_file("/etc/services", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                { char *c = strchr(line, '#');
                  if (c != NULL) *c = '\0'; }
                first = strtok_r(line, " \t", &save);
                if (first == NULL)
                        continue;
                tok = strtok_r(NULL, " \t", &save);
                if (tok == NULL)
                        continue;
                slash = strchr(tok, '/');
                if (slash == NULL)
                        continue;
                *slash = '\0';
                if (proto != NULL && strcmp(slash + 1, proto) != 0)
                        continue;
                vp = tok;
                v = shield_parse_dec(&vp);
                if (*vp != '\0' || v < 0 || v > 65535)
                        continue;
                if (strcmp(first, service) == 0) {
                        *port = (int)v;
                        free(data);
                        return 0;
                }
                /* aliases after the port field */
                while ((tok = strtok_r(NULL, " \t", &save)) != NULL)
                        if (strcmp(tok, service) == 0) {
                                *port = (int)v;
                                free(data);
                                return 0;
                        }
        }
        free(data);
        return -1;
}

/* Reverse: port -> service name from /etc/services. */
static int service_name(int port, int socktype,
                        char *serv, size_t servsz)
{
        char *data, *p, *end, *line, *save, *tok, *first, *slash;
        const char *vp;
        size_t len = 0;
        const char *proto = NULL;

        serv[0] = '\0';
        if (socktype == SOCK_STREAM)      proto = "tcp";
        else if (socktype == SOCK_DGRAM)  proto = "udp";
        if ((data = read_guest_file("/etc/services", &len)) == NULL)
                return -1;
        end = data + len;
        p = data;
        while ((line = next_line(&p, end)) != NULL) {
                { char *c = strchr(line, '#');
                  if (c != NULL) *c = '\0'; }
                first = strtok_r(line, " \t", &save);
                if (first == NULL)
                        continue;
                tok = strtok_r(NULL, " \t", &save);
                if (tok == NULL)
                        continue;
                slash = strchr(tok, '/');
                if (slash == NULL)
                        continue;
                *slash = '\0';
                vp = tok;
                if (shield_parse_dec(&vp) != (long)port || *vp != '\0')
                        continue;
                if (proto != NULL && strcmp(slash + 1, proto) != 0)
                        continue;
                snprintf(serv, servsz, "%s", first);
                free(data);
                return 0;
        }
        free(data);
        return -1;
}

/* ---- DNS wire format ----------------------------------------------- */

static unsigned dns_query_id(void)
{
        static unsigned seq;

        return (unsigned)(getpid() * 2654435761u +
                          time(NULL) * 40503u +
                          __sync_add_and_fetch(&seq, 1)) & 0xffff;
}

/* Build a query for @name into q; returns the length, 0 on error. */
static size_t dns_build_query(unsigned char *q, size_t qsz, unsigned id,
                              const char *name, int qtype)
{
        size_t nlen = strlen(name), off = 12, ni = 0;
        unsigned char *lp;

        if (nlen > 0 && name[nlen - 1] == '.')
                nlen--;                       /* strip the root dot */
        if (nlen == 0 || nlen > 253)
                return 0;
        while (ni < nlen) {
                const char *dot = memchr(name + ni, '.', nlen - ni);
                size_t ll = dot != NULL ? (size_t)(dot - (name + ni))
                                        : nlen - ni;

                if (ll == 0 || ll > 63)       /* empty/oversized label */
                        return 0;
                if (off + 1 + ll + 5 > qsz)
                        return 0;
                q[off++] = (unsigned char)ll;
                memcpy(q + off, name + ni, ll);
                off += ll;
                ni += ll + 1;
        }
        q[off++] = 0;
        lp = q;                               /* header written last */
        lp[0] = (unsigned char)(id >> 8);
        lp[1] = (unsigned char)id;
        lp[2] = 0x01;                         /* recursion desired */
        lp[3] = 0x00;
        lp[4] = 0; lp[5] = 1;                 /* qdcount = 1 */
        lp[6] = lp[7] = lp[8] = lp[9] = 0;
        lp[10] = lp[11] = 0;
        q[off++] = (unsigned char)(qtype >> 8);
        q[off++] = (unsigned char)qtype;
        q[off++] = 0; q[off++] = 1;           /* class IN */
        return off;
}

/* Decompress the name at @off into dst; returns the length or -1. */
static int dn_dec(const unsigned char *m, size_t ml, size_t off,
                  char *dst, size_t dstsz)
{
        size_t di = 0;
        int jumps = 0;

        for (;;) {
                unsigned char l;

                if (off >= ml)
                        return -1;
                l = m[off++];
                if (l == 0)
                        break;
                if ((l & 0xc0) == 0xc0) {
                        unsigned ptr;

                        if (off >= ml)
                                return -1;
                        ptr = ((unsigned)(l & 0x3f) << 8) | m[off++];
                        if (++jumps > 128)
                                return -1;
                        off = ptr;
                        continue;
                }
                if (l & 0xc0)
                        return -1;
                if (di + l + 2 > dstsz || off + l > ml)
                        return -1;
                memcpy(dst + di, m + off, l);
                off += l;
                di += l;
                dst[di++] = '.';
        }
        if (di == 0) {
                if (dstsz < 2)
                        return -1;
                dst[0] = '.';
                dst[1] = '\0';
                return 1;
        }
        dst[di] = '\0';
        return (int)di;
}

/* Walk over the name at @off; returns the offset right after it. */
static long skip_name(const unsigned char *m, size_t ml, size_t off)
{
        long ret = -1;
        int jumps = 0;

        for (;;) {
                unsigned char l;

                if (off >= ml)
                        return -1;
                l = m[off];
                if (l == 0) {
                        off++;
                        break;
                }
                if ((l & 0xc0) == 0xc0) {
                        unsigned ptr;

                        if (off + 1 >= ml)
                                return -1;
                        if (ret < 0)
                                ret = (long)(off + 2);
                        if (++jumps > 128)
                                return -1;
                        ptr = ((unsigned)(l & 0x3f) << 8) | m[off + 1];
                        off = ptr;
                        continue;
                }
                if (l & 0xc0)
                        return -1;
                if (off + 1 + l > ml)
                        return -1;
                off += 1 + l;
        }
        return ret >= 0 ? ret : (long)off;
}

/* Parse the answers of @m into a4/a6; the first CNAME target lands in
 * @canon, the first PTR name in @ptr (either may be NULL to ignore).
 * Returns 0 when the message is sane, -1 when malformed. */
static int dns_parse_answers(const unsigned char *m, size_t ml,
                             int want4, int want6,
                             unsigned char *a4, int *n4,
                             unsigned char *a6, int *n6,
                             char *canon, size_t canonsz,
                             char *ptr, size_t ptrsz)
{
        long p;
        size_t off;
        int qd, an, i, type, rdlen;
        unsigned char *rd;

        if (ml < 12)
                return -1;
        qd = (m[4] << 8) | m[5];
        an = (m[6] << 8) | m[7];
        off = 12;
        for (i = 0; i < qd; i++) {
                p = skip_name(m, ml, off);
                if (p < 0 || (size_t)p + 4 > ml)
                        return -1;
                off = (size_t)p + 4;
        }
        for (i = 0; i < an; i++) {
                p = skip_name(m, ml, off);
                if (p < 0 || (size_t)p + 10 > ml)
                        return -1;
                type = (m[p] << 8) | m[p + 1];
                /* class at p+2, ttl at p+4 */
                rdlen = (m[p + 8] << 8) | m[p + 9];
                rd = (unsigned char *)m + p + 10;
                if ((size_t)(rd - m) + rdlen > ml)
                        return -1;
                if (((m[p + 2] << 8) | m[p + 3]) == 1) {   /* class IN */
                        if (type == 5 && canon != NULL && canon[0] == '\0')
                                dn_dec(m, ml, (size_t)(rd - m),
                                       canon, canonsz);
                        if (type == 12 && ptr != NULL && ptr[0] == '\0')
                                dn_dec(m, ml, (size_t)(rd - m),
                                       ptr, ptrsz);
                        if (type == 1 && want4 && rdlen == 4 &&
                            *n4 < RSLV_ADDR_MAX) {
                                memcpy(a4 + (size_t)(*n4)++ * 4, rd, 4);
                        } else if (type == 28 && want6 && rdlen == 16 &&
                                   *n6 < RSLV_ADDR_MAX) {
                                memcpy(a6 + (size_t)(*n6)++ * 16, rd, 16);
                        }
                }
                off = (size_t)(rd - m) + (size_t)rdlen;
        }
        return 0;
}

/* TCP fallback for truncated responses. */
static int dns_tcp(const struct rslv *r, const unsigned char *q,
                   size_t qlen, unsigned char *ans, size_t anssz,
                   unsigned id)
{
        int i, fd, rcode, got;
        unsigned char fr[2];
        size_t n;
        struct timeval tv;

        for (i = 0; i < r->n_ns; i++) {
                struct sockaddr *sa = (struct sockaddr *)&r->ns[i];
                socklen_t salen = sa->sa_family == AF_INET
                        ? sizeof(struct sockaddr_in)
                        : sizeof(struct sockaddr_in6);

                fd = socket(sa->sa_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
                if (fd < 0)
                        continue;
                tv.tv_sec = r->timeout;
                tv.tv_usec = 0;
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                if (connect(fd, sa, salen) == 0) {
                        fr[0] = (unsigned char)(qlen >> 8);
                        fr[1] = (unsigned char)qlen;
                        if (write(fd, fr, 2) == 2 &&
                            write(fd, q, qlen) == (ssize_t)qlen &&
                            read(fd, fr, 2) == 2) {
                                n = ((size_t)fr[0] << 8) | fr[1];
                                if (n > anssz)
                                        n = anssz;
                                got = 0;
                                while (got < (int)n) {
                                        ssize_t rdx = read(fd, ans + got,
                                                           n - (size_t)got);

                                        if (rdx <= 0)
                                                break;
                                        got += (int)rdx;
                                }
                                close(fd);
                                if (got >= 12 &&
                                    ((ans[0] << 8) | ans[1]) == (int)id &&
                                    (ans[2] & 0x80)) {
                                        rcode = ans[3] & 0x0f;
                                        if (rcode == 3)
                                                return -ENOENT;
                                        if (rcode == 0)
                                                return got;
                                }
                                continue;   /* next nameserver */
                        }
                }
                close(fd);
        }
        return -EAGAIN;
}

/* Send the query to every nameserver in parallel (musl-style) and
 * return the response: >0 length, -ENOENT (NXDOMAIN), -EAGAIN. */
static int dns_exchange(const struct rslv *r, const unsigned char *q,
                        size_t qlen, unsigned char *ans, size_t anssz,
                        unsigned id)
{
        int fd4 = -1, fd6 = -1, attempt, i, rcode;
        ssize_t n;

        for (attempt = 0; attempt < r->attempts; attempt++) {
                struct pollfd pf[2];
                int npf = 0;

                for (i = 0; i < r->n_ns; i++) {
                        struct sockaddr *sa =
                                (struct sockaddr *)&r->ns[i];
                        socklen_t salen = sa->sa_family == AF_INET
                                ? sizeof(struct sockaddr_in)
                                : sizeof(struct sockaddr_in6);

                        if (sa->sa_family == AF_INET) {
                                if (fd4 < 0)
                                        fd4 = socket(AF_INET,
                                                     SOCK_DGRAM |
                                                     SOCK_CLOEXEC, 0);
                                if (fd4 >= 0)
                                        sendto(fd4, q, qlen, 0, sa, salen);
                        } else {
                                if (fd6 < 0)
                                        fd6 = socket(AF_INET6,
                                                     SOCK_DGRAM |
                                                     SOCK_CLOEXEC, 0);
                                if (fd6 >= 0)
                                        sendto(fd6, q, qlen, 0, sa, salen);
                        }
                }
                if (fd4 >= 0) {
                        pf[npf].fd = fd4;
                        pf[npf].events = POLLIN;
                        pf[npf].revents = 0;
                        npf++;
                }
                if (fd6 >= 0) {
                        pf[npf].fd = fd6;
                        pf[npf].events = POLLIN;
                        pf[npf].revents = 0;
                        npf++;
                }
                if (npf == 0)
                        return -EAGAIN;
                if (poll(pf, (nfds_t)npf, r->timeout * 1000) <= 0)
                        continue;
                for (i = 0; i < npf; i++) {
                        if (!(pf[i].revents & POLLIN))
                                continue;
                        n = recvfrom(pf[i].fd, ans, anssz, 0, NULL, NULL);
                        if (n < 12)
                                continue;
                        if (((ans[0] << 8) | ans[1]) != (int)id)
                                continue;    /* stale/wrong answer */
                        if (!(ans[2] & 0x80))
                                continue;   /* not a response */
                        rcode = ans[3] & 0x0f;
                        if (rcode == 3)
                                return -ENOENT;   /* NXDOMAIN: hard */
                        if (rcode == 0) {
                                if (ans[2] & 0x02)      /* TC: retry TCP */
                                        return dns_tcp(r, q, qlen, ans,
                                                       anssz, id);
                                return (int)n;
                        }
                        /* SERVFAIL/REFUSED/...: try the next round */
                }
        }
        return -EAGAIN;
}

/* One DNS name lookup: A and/or AAAA into a4/a6; returns 0, or
 * -EAGAIN when every server failed, -ENOENT on NXDOMAIN. */
static int dns_lookup_name(const struct rslv *r, const char *name,
                           int want4, int want6,
                           unsigned char *a4, int *n4,
                           unsigned char *a6, int *n6,
                           char *canon, size_t canonsz)
{
        unsigned char q[280];
        unsigned char ans[4096];
        size_t qlen;
        int n, soft = 0;

        *n4 = *n6 = 0;
        if (canon != NULL)
                canon[0] = '\0';
        if (want4) {
                unsigned id = dns_query_id();

                qlen = dns_build_query(q, sizeof(q), id, name, 1);
                if (qlen == 0)
                        return -ENOENT;
                n = dns_exchange(r, q, qlen, ans, sizeof(ans), id);
                if (n > 0) {
                        if (dns_parse_answers(ans, (size_t)n, 1, 0,
                                              a4, n4, NULL, NULL,
                                              canon, canonsz,
                                              NULL, 0) != 0)
                                return -EAGAIN;
                } else if (n == -ENOENT) {
                        return -ENOENT;
                } else {
                        soft = 1;
                }
        }
        if (want6) {
                unsigned id = dns_query_id();

                qlen = dns_build_query(q, sizeof(q), id, name, 28);
                if (qlen == 0)
                        return -ENOENT;
                n = dns_exchange(r, q, qlen, ans, sizeof(ans), id);
                if (n > 0) {
                        if (dns_parse_answers(ans, (size_t)n, 0, 1,
                                              NULL, NULL, a6, n6,
                                              canon, canonsz,
                                              NULL, 0) != 0)
                                return -EAGAIN;
                } else if (n == -ENOENT) {
                        return -ENOENT;
                } else {
                        soft = 1;
                }
        }
        if (*n4 > 0 || *n6 > 0)
                return 0;
        return soft ? -EAGAIN : -ENOENT;
}

static int count_dots(const char *s)
{
        int n = 0;

        for (; *s != '\0'; s++)
                if (*s == '.')
                        n++;
        return n;
}

/* ---- getaddrinfo --------------------------------------------------- */

/* The shim frees nodes and canonical names separately. libc may instead
 * share one allocation across a whole result list (notably musl). Copy
 * fallback answers into the shim's layout and let libc free its own list. */
static int fallback_getaddrinfo(const char *node, const char *service,
                                const struct addrinfo *hints,
                                struct addrinfo **res)
{
        struct addrinfo *native, *head = NULL, **next = &head;
        int rc = real_getaddrinfo(node, service, hints, &native);

        if (rc != 0)
                return rc;
        for (const struct addrinfo *p = native; p; p = p->ai_next) {
                struct addrinfo *ai = malloc(sizeof(*ai) + p->ai_addrlen);

                if (!ai)
                        goto oom;
                *ai = *p;
                ai->ai_next = NULL;
                *next = ai;
                next = &ai->ai_next;
                if (p->ai_addr) {
                        ai->ai_addr = (struct sockaddr *)(ai + 1);
                        memcpy(ai->ai_addr, p->ai_addr, p->ai_addrlen);
                }
                if (p->ai_canonname) {
                        ai->ai_canonname = strdup(p->ai_canonname);
                        if (!ai->ai_canonname)
                                goto oom;
                }
        }
        real_freeaddrinfo(native);
        *res = head;
        return 0;

oom:
        real_freeaddrinfo(native);
        freeaddrinfo(head);
        return EAI_MEMORY;
}

int getaddrinfo(const char *restrict node, const char *restrict service,
                const struct addrinfo *restrict hints,
                struct addrinfo **restrict res)
{
        struct rslv r;
        unsigned char a4[RSLV_ADDR_MAX * 4];
        unsigned char a6[RSLV_ADDR_MAX * 16];
        char canon[256];
        char cand[256 + RSLV_SEARCH_LEN];
        int n4 = 0, n6 = 0, i, j, rc, port = 0;
        int family = AF_UNSPEC, socktype = 0, protocol = 0, flags = 0;
        int want4, want6;
        struct addrinfo *head = NULL, *tail = NULL;
        char **canon_slot = NULL;

        init_real_all_once();
        if (res == NULL)
                return EAI_SYSTEM;
        *res = NULL;
        canon[0] = '\0';
        dbg("resolver: getaddrinfo(\"%s\", \"%s\")", node, service);
        if (hints != NULL) {
            static const int socktypes[] =
                    { 0, SOCK_STREAM, SOCK_DGRAM, SOCK_RAW, SOCK_SEQPACKET };
            int st_ok = 0;

            family = hints->ai_family;
            socktype = hints->ai_socktype;
            protocol = hints->ai_protocol;
            flags = hints->ai_flags;
            if (family != AF_UNSPEC && family != AF_INET &&
                family != AF_INET6)
                    return EAI_FAMILY;
            for (i = 0; i < 5; i++)
                    if (socktype == socktypes[i])
                            st_ok = 1;
            if (!st_ok)
                    return EAI_SOCKTYPE;
            /* protocol: 0, TCP and UDP pass through; anything else is
             * accepted as-is (raw sockets carry their own protocol
             * numbers, and refusing them would break ping(1)) */
        }
        if (node == NULL && service == NULL)
                return EAI_NONAME;

        /* service first: the same rules apply to every family */
        if (service != NULL) {
                if (service_port(service, socktype, &port) != 0)
                        return EAI_SERVICE;
                if ((flags & AI_NUMERICSERV) != 0) {
                        const char *s = service;
                        int numeric = 1;

                        for (; *s != '\0'; s++)
                                if (*s < '0' || *s > '9')
                                        numeric = 0;
                        if (!numeric)
                                return EAI_SERVICE;
                }
        }

        want4 = (family == AF_UNSPEC || family == AF_INET);
        want6 = (family == AF_UNSPEC || family == AF_INET6);
        if ((flags & AI_ADDRCONFIG) != 0) {
                int s4 = socket(AF_INET, SOCK_DGRAM, 0);
                int s6 = socket(AF_INET6, SOCK_DGRAM, 0);

                if (s4 < 0)
                        want4 = 0;
                else
                        close(s4);
                if (s6 < 0)
                        want6 = 0;
                else
                        close(s6);
                if (!want4 && !want6)
                        return EAI_NONAME;
        }

        if (node == NULL) {
                /* passive: the ANY addresses; active: loopback */
                int fams[2];
                int nf = 0;

                if (want4)
                        fams[nf++] = AF_INET;
                if (want6)
                        fams[nf++] = AF_INET6;
                for (i = 0; i < nf; i++) {
                        struct addrinfo *ai;
                        struct sockaddr_in *s4;
                        struct sockaddr_in6 *s6;
                        size_t salen = fams[i] == AF_INET
                                ? sizeof(*s4) : sizeof(*s6);

                        ai = malloc(sizeof(*ai) + salen);
                        if (ai == NULL)
                                return EAI_MEMORY;
                        memset(ai, 0, sizeof(*ai) + salen);
                        ai->ai_family = fams[i];
                        ai->ai_addrlen = (socklen_t)salen;
                        ai->ai_addr = (struct sockaddr *)(ai + 1);
                        if (fams[i] == AF_INET) {
                                s4 = (struct sockaddr_in *)ai->ai_addr;
                                s4->sin_family = AF_INET;
                                s4->sin_port = htons((unsigned short)port);
                                if ((flags & AI_PASSIVE) == 0)
                                        s4->sin_addr.s_addr =
                                                htonl(INADDR_LOOPBACK);
                        } else {
                                s6 = (struct sockaddr_in6 *)ai->ai_addr;
                                s6->sin6_family = AF_INET6;
                                s6->sin6_port = htons((unsigned short)port);
                                if ((flags & AI_PASSIVE) == 0)
                                        s6->sin6_addr = in6addr_loopback;
                                else
                                        s6->sin6_addr = in6addr_any;
                        }
                        ai->ai_socktype = socktype;
                        ai->ai_protocol = protocol;
                        if (ai->ai_socktype == 0) {
                                ai->ai_socktype = SOCK_STREAM;
                                ai->ai_protocol = 0;
                        }
                        if (head == NULL) {
                                head = tail = ai;
                        } else {
                                tail->ai_next = ai;
                                tail = ai;
                        }
                        if (canon_slot == NULL)
                                canon_slot = &ai->ai_canonname;
                }
                goto done;
        }

        /* numeric address? */
        {
                struct in_addr v4;
                struct in6_addr v6;

                if (want4 && inet_pton(AF_INET, node, &v4) == 1) {
                        memcpy(a4, &v4, 4);
                        n4 = 1;
                        want6 = 0;
                } else if (want6 && inet_pton(AF_INET6, node, &v6) == 1) {
                        memcpy(a6, &v6, 16);
                        n6 = 1;
                        want4 = 0;
                }
        }
        if ((n4 > 0 || n6 > 0) && (flags & AI_CANONNAME) != 0)
                snprintf(canon, sizeof(canon), "%s", node);

        /* hosts file */
        if (n4 == 0 && n6 == 0 && (flags & AI_NUMERICHOST) == 0) {
                (void)hosts_lookup(node, want4, want6,
                                   a4, &n4, a6, &n6,
                                   canon, sizeof(canon));
                dbg("resolver: hosts gave %d v4 + %d v6", n4, n6);
        }

        /* DNS */
        if (n4 == 0 && n6 == 0 && (flags & AI_NUMERICHOST) == 0) {
                if (rslv_load(&r) == 0 && r.n_ns > 0) {
                        dbg("resolver: %d nameservers, querying DNS",
                            r.n_ns);
                        int ndots = count_dots(node);
                        int soft = 0;
                        int niter = r.n_search + 1;
                        int k;

                        /* search list: fewer dots than ndots means the
                         * search domains are tried first (RFC 1535);
                         * the bare name always runs exactly once */
                        for (k = 0; k < niter; k++) {
                                int use_search = ndots < r.ndots
                                        ? k < r.n_search /* search first */
                                        : k > 0;        /* bare first */

                                if (use_search) {
                                        int si = ndots < r.ndots
                                                ? k : k - 1;

                                        snprintf(cand, sizeof(cand),
                                                 "%s.%s",
                                                 r.search[si], node);
                                } else {
                                        snprintf(cand, sizeof(cand),
                                                 "%s", node);
                                }
                                rc = dns_lookup_name(&r, cand, want4, want6,
                                                     a4, &n4, a6, &n6,
                                                     canon, sizeof(canon));
                                dbg("resolver: dns %s -> %d (%d v4, %d v6)",
                                    cand, rc, n4, n6);
                                if (rc == 0)
                                        break;
                                if (rc == -EAGAIN)
                                        soft = 1;
                        }
                        if (n4 == 0 && n6 == 0)
                                return soft ? EAI_AGAIN : EAI_NONAME;
                } else {
                        /* no guest resolv.conf / no nameserver:
                         * host resolver semantics as the fallback */
                        dbg("resolver: no guest resolv.conf; delegating");
                        return fallback_getaddrinfo(node, service, hints, res);
                }
        }

        /* build the result list */
        {
                int total = n4 + n6;
                unsigned char *addrp;

                if (total == 0)
                        return EAI_NONAME;
                for (i = 0; i < total; i++) {
                        int fam;

                        if (i < n4) {
                                fam = AF_INET;
                                addrp = a4 + (size_t)i * 4;
                        } else {
                                fam = AF_INET6;
                                addrp = a6 + (size_t)(i - n4) * 16;
                        }
                        for (j = 0; j < 2; j++) {
                                struct addrinfo *ai;
                                struct sockaddr_in *s4;
                                struct sockaddr_in6 *s6;
                                size_t salen = fam == AF_INET
                                        ? sizeof(*s4) : sizeof(*s6);
                                int st, pr;

                                if (socktype != 0) {
                                        if (j > 0)
                                                break;
                                        st = socktype;
                                        pr = protocol;
                                        if (pr == 0) {
                                                pr = st == SOCK_STREAM
                                                        ? IPPROTO_TCP
                                                        : IPPROTO_UDP;
                                        }
                                } else if (j == 0) {
                                        st = SOCK_STREAM;
                                        pr = IPPROTO_TCP;
                                } else {
                                        st = SOCK_DGRAM;
                                        pr = IPPROTO_UDP;
                                }
                                ai = malloc(sizeof(*ai) + salen);
                                if (ai == NULL) {
                                        freeaddrinfo(head);
                                        return EAI_MEMORY;
                                }
                                memset(ai, 0, sizeof(*ai) + salen);
                                ai->ai_family = fam;
                                ai->ai_addrlen = (socklen_t)salen;
                                ai->ai_addr = (struct sockaddr *)(ai + 1);
                                ai->ai_socktype = st;
                                ai->ai_protocol = pr;
                                if (fam == AF_INET) {
                                        s4 = (struct sockaddr_in *)ai->ai_addr;
                                        s4->sin_family = AF_INET;
                                        s4->sin_port =
                                                htons((unsigned short)port);
                                        memcpy(&s4->sin_addr, addrp, 4);
                                } else {
                                        s6 = (struct sockaddr_in6 *)ai->ai_addr;
                                        s6->sin6_family = AF_INET6;
                                        s6->sin6_port =
                                                htons((unsigned short)port);
                                        memcpy(&s6->sin6_addr, addrp, 16);
                                }
                                if (head == NULL) {
                                        head = tail = ai;
                                } else {
                                        tail->ai_next = ai;
                                        tail = ai;
                                }
                                if (canon_slot == NULL)
                                        canon_slot = &ai->ai_canonname;
                        }
                }
        }

done:
        if (canon_slot != NULL && (flags & AI_CANONNAME) != 0) {
                if (canon[0] == '\0')
                        snprintf(canon, sizeof(canon), "%s",
                                 node != NULL ? node : "");
                *canon_slot = strdup(canon);
        }
        *res = head;
        return 0;
}

void freeaddrinfo(struct addrinfo *res)
{
        struct addrinfo *p, *next;

        init_real_all_once();
        for (p = res; p != NULL; p = next) {
                next = p->ai_next;
                free(p->ai_canonname);
                free(p);
        }
}

/* ---- getnameinfo --------------------------------------------------- */

int getnameinfo(const struct sockaddr *restrict sa, socklen_t salen,
                char *restrict host, socklen_t hostlen,
                char *restrict serv, socklen_t servlen, int flags)
{
        char num[64];
        int port;

        init_real_all_once();
        if (sa == NULL)
                return EAI_FAIL;
        if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
                return EAI_FAMILY;
        if (host == NULL && serv == NULL)
                return EAI_NONAME;
        if (sa->sa_family == AF_INET) {
                if (salen < (socklen_t)sizeof(struct sockaddr_in))
                        return EAI_FAIL;
                port = ntohs(((struct sockaddr_in *)sa)->sin_port);
                if (inet_ntop(AF_INET, &((struct sockaddr_in *)sa)->sin_addr,
                              num, sizeof(num)) == NULL)
                        return EAI_SYSTEM;
        } else {
                if (salen < (socklen_t)sizeof(struct sockaddr_in6))
                        return EAI_FAIL;
                port = ntohs(((struct sockaddr_in6 *)sa)->sin6_port);
                if (inet_ntop(AF_INET6,
                              &((struct sockaddr_in6 *)sa)->sin6_addr,
                              num, sizeof(num)) == NULL)
                        return EAI_SYSTEM;
        }

        if (host != NULL && hostlen > 0) {
                char name[256];
                int found = 0;

                if ((flags & NI_NUMERICHOST) == 0) {
                        /* /etc/hosts first, then a PTR query */
                        if (hosts_lookup_addr(sa, salen, name, sizeof(name)))
                                found = 1;
                        else {
                                struct rslv r;
                                unsigned char q[280], ans[4096];
                                char rname[256];
                                unsigned id;
                                size_t qlen;
                                int n;

                                if (sa->sa_family == AF_INET) {
                                        const unsigned char *b =
                                                (const unsigned char *)
                                                &((struct sockaddr_in *)sa)
                                                        ->sin_addr.s_addr;

                                        snprintf(rname, sizeof(rname),
                                                 "%u.%u.%u.%u.in-addr.arpa",
                                                 b[3], b[2], b[1], b[0]);
                                } else {
                                        const unsigned char *b =
                                                (const unsigned char *)
                                                &((struct sockaddr_in6 *)sa)
                                                        ->sin6_addr;
                                        int k, off = 0;

                                        for (k = 15; k >= 0; k--)
                                                off += snprintf(
                                                        rname + off,
                                                        sizeof(rname) - off,
                                                        "%x.%x.",
                                                        b[k] & 0x0f,
                                                        b[k] >> 4);
                                        snprintf(rname + off,
                                                 sizeof(rname) - off,
                                                 "ip6.arpa");
                                }
                                if (rslv_load(&r) == 0 && r.n_ns > 0) {
                                        id = dns_query_id();
                                        qlen = dns_build_query(
                                                q, sizeof(q), id, rname, 12);
                                        if (qlen != 0) {
                                                n = dns_exchange(
                                                        &r, q, qlen, ans,
                                                        sizeof(ans), id);
                                                if (n > 0) {
                                                        int nn4 = 0, nn6 = 0;
                                                        unsigned char dummy4[RSLV_ADDR_MAX * 4];
                                                        unsigned char dummy6[RSLV_ADDR_MAX * 16];
                                                        char ptrname[256];

                                                        if (dns_parse_answers(
                                                                ans, (size_t)n,
                                                                0, 0,
                                                                dummy4, &nn4,
                                                                dummy6, &nn6,
                                                                NULL, 0,
                                                                ptrname,
                                                                sizeof(ptrname)) == 0 &&
                                                            ptrname[0] != '\0') {
                                                                snprintf(name,
                                                                         sizeof(name),
                                                                         "%s",
                                                                         ptrname);
                                                                found = 1;
                                                        }
                                                }
                                        }
                                }
                        }
                }
                if (!found) {
                        if ((flags & NI_NAMEREQD) != 0) {
                                if (host != NULL && hostlen > 0)
                                        host[0] = '\0';
                                return EAI_NONAME;
                        }
                        snprintf(name, sizeof(name), "%s", num);
                }
                snprintf(host, hostlen, "%s", name);
        }
        if (serv != NULL && servlen > 0) {
                char sname[64];

                if ((flags & NI_NUMERICSERV) != 0 ||
                    service_name(port, 0, sname, sizeof(sname)) != 0)
                        snprintf(sname, sizeof(sname), "%u", (unsigned)port);
                snprintf(serv, servlen, "%s", sname);
        }
        return 0;
}

/* ---- gethostby* ---------------------------------------------------- */

/* h_errno values: HOST_NOT_FOUND & friends are POSIX; NETDB_INTERNAL
 * is a glibc extension, musl callers never inspect it. */
#ifndef NETDB_INTERNAL
#define NETDB_INTERNAL (-1)
#endif

static __thread struct hostent h_hostent;
static __thread char h_name[256];
static __thread char *h_aliases[RSLV_ADDR_MAX + 2];
static __thread char *h_addrs[RSLV_ADDR_MAX + 2];
static __thread unsigned char h_addrdata[RSLV_ADDR_MAX][16];

/* Shared forward/reverse lookup for the gethostby* family.
 * Returns 1 with h_hostent filled, 0 = not found; on 0 the caller
 * may delegate to the real libc. */
static int hostent_fill(const char *name, int family)
{
        struct rslv r;
        unsigned char a4[RSLV_ADDR_MAX * 4];
        unsigned char a6[RSLV_ADDR_MAX * 16];
        int n4 = 0, n6 = 0, n, i;

        dbg("resolver: gethostbyname2(\"%s\", %d)", name, family);
        memset(&h_hostent, 0, sizeof(h_hostent));
        h_name[0] = '\0';
        if (family == AF_INET) {
                struct in_addr v;

                if (inet_pton(AF_INET, name, &v) == 1) {
                        memcpy(h_addrdata[0], &v, 4);
                        snprintf(h_name, sizeof(h_name), "%s", name);
                        h_hostent.h_name = h_name;
                        h_aliases[0] = NULL;
                        h_hostent.h_aliases = h_aliases;
                        h_addrs[0] = (char *)h_addrdata[0];
                        h_addrs[1] = NULL;
                        h_hostent.h_addrtype = AF_INET;
                        h_hostent.h_length = 4;
                        h_hostent.h_addr_list = h_addrs;
                        return 1;
                }
        } else if (family == AF_INET6) {
                struct in6_addr v;

                if (inet_pton(AF_INET6, name, &v) == 1) {
                        memcpy(h_addrdata[0], &v, 16);
                        snprintf(h_name, sizeof(h_name), "%s", name);
                        h_hostent.h_name = h_name;
                        h_aliases[0] = NULL;
                        h_hostent.h_aliases = h_aliases;
                        h_addrs[0] = (char *)h_addrdata[0];
                        h_addrs[1] = NULL;
                        h_hostent.h_addrtype = AF_INET6;
                        h_hostent.h_length = 16;
                        h_hostent.h_addr_list = h_addrs;
                        return 1;
                }
        }
        n = hosts_lookup(name, family == AF_INET6 ? 0 : 1,
                         family == AF_INET ? 0 : 1,
                         a4, &n4, a6, &n6, h_name, sizeof(h_name));
        if (n <= 0 && rslv_load(&r) == 0 && r.n_ns > 0) {
                if (dns_lookup_name(&r, name,
                                    family == AF_INET6 ? 0 : 1,
                                    family == AF_INET ? 0 : 1,
                                    a4, &n4, a6, &n6,
                                    h_name[0] == '\0' ? h_name : NULL,
                                    sizeof(h_name)) == 0)
                        n = 1;
        }
        if (n4 + n6 == 0)
                return 0;
        if (h_name[0] == '\0')
                snprintf(h_name, sizeof(h_name), "%s", name);
        h_hostent.h_name = h_name;
        h_aliases[0] = NULL;
        h_hostent.h_aliases = h_aliases;
        for (i = 0; i < n4; i++) {
                memcpy(h_addrdata[i], a4 + (size_t)i * 4, 4);
                h_addrs[i] = (char *)h_addrdata[i];
        }
        for (i = 0; i < n6; i++) {
                memcpy(h_addrdata[n4 + i], a6 + (size_t)i * 16, 16);
                h_addrs[n4 + i] = (char *)h_addrdata[n4 + i];
        }
        h_addrs[n4 + n6] = NULL;
        h_hostent.h_addrtype = n4 > 0 ? AF_INET : AF_INET6;
        h_hostent.h_length = n4 > 0 ? 4 : 16;
        h_hostent.h_addr_list = h_addrs;
        return 1;
}

struct hostent *gethostbyname(const char *name)
{
        init_real_all_once();
        if (name == NULL) {
                h_errno = HOST_NOT_FOUND;
                return NULL;
        }
        if (hostent_fill(name, AF_INET))
                return &h_hostent;
        h_errno = HOST_NOT_FOUND;
        return real_gethostbyname(name);
}

struct hostent *gethostbyname2(const char *name, int family)
{
        init_real_all_once();
        if (name == NULL || (family != AF_INET && family != AF_INET6)) {
                h_errno = NETDB_INTERNAL;
                return NULL;
        }
        if (hostent_fill(name, family))
                return &h_hostent;
        h_errno = HOST_NOT_FOUND;
        return real_gethostbyname2(name, family);
}

struct hostent *gethostbyaddr(const void *addr, socklen_t len, int type)
{
        struct sockaddr_storage ss;
        struct sockaddr_in *s4;
        struct sockaddr_in6 *s6;
        struct rslv r;
        unsigned char q[280], ans[4096];
        char rname[128];
        unsigned id;
        size_t qlen;
        int n;

        init_real_all_once();
        if (addr == NULL || len <= 0)
                return NULL;
        memset(&ss, 0, sizeof(ss));
        if (type == AF_INET && len >= (socklen_t)sizeof(*s4)) {
                const unsigned char *b = addr;

                s4 = (struct sockaddr_in *)&ss;
                s4->sin_family = AF_INET;
                memcpy(&s4->sin_addr, addr, 4);
                snprintf(rname, sizeof(rname),
                         "%u.%u.%u.%u.in-addr.arpa",
                         b[3], b[2], b[1], b[0]);
        } else if (type == AF_INET6 && len >= (socklen_t)sizeof(*s6)) {
                const unsigned char *b = addr;
                int k, off = 0;

                s6 = (struct sockaddr_in6 *)&ss;
                s6->sin6_family = AF_INET6;
                memcpy(&s6->sin6_addr, addr, 16);
                for (k = 15; k >= 0; k--)
                        off += snprintf(rname + off, sizeof(rname) - off,
                                        "%x.%x.", b[k] & 0x0f, b[k] >> 4);
                snprintf(rname + off, sizeof(rname) - off, "ip6.arpa");
        } else {
                h_errno = NETDB_INTERNAL;
                return NULL;
        }
        if (hosts_lookup_addr((struct sockaddr *)&ss, sizeof(ss),
                              h_name, sizeof(h_name))) {
                h_hostent.h_name = h_name;
                h_aliases[0] = NULL;
                h_hostent.h_aliases = h_aliases;
                memcpy(h_addrdata[0], addr, type == AF_INET ? 4 : 16);
                h_addrs[0] = (char *)h_addrdata[0];
                h_addrs[1] = NULL;
                h_hostent.h_addrtype = type;
                h_hostent.h_length = type == AF_INET ? 4 : 16;
                h_hostent.h_addr_list = h_addrs;
                return &h_hostent;
        }
        if (rslv_load(&r) == 0 && r.n_ns > 0) {
                id = dns_query_id();
                qlen = dns_build_query(q, sizeof(q), id, rname, 12);
                if (qlen != 0) {
                        n = dns_exchange(&r, q, qlen, ans, sizeof(ans), id);
                        if (n > 0) {
                                int nn4 = 0, nn6 = 0;
                                unsigned char d4[RSLV_ADDR_MAX * 4];
                                unsigned char d6[RSLV_ADDR_MAX * 16];
                                char ptrname[256];

                                if (dns_parse_answers(ans, (size_t)n, 0, 0,
                                                      d4, &nn4, d6, &nn6,
                                                      NULL, 0,
                                                      ptrname,
                                                      sizeof(ptrname)) == 0 &&
                                    ptrname[0] != '\0') {
                                        snprintf(h_name, sizeof(h_name),
                                                 "%s", ptrname);
                                        h_hostent.h_name = h_name;
                                        h_aliases[0] = NULL;
                                        h_hostent.h_aliases = h_aliases;
                                        memcpy(h_addrdata[0], addr,
                                               type == AF_INET ? 4 : 16);
                                        h_addrs[0] = (char *)h_addrdata[0];
                                        h_addrs[1] = NULL;
                                        h_hostent.h_addrtype = type;
                                        h_hostent.h_length =
                                                type == AF_INET ? 4 : 16;
                                        h_hostent.h_addr_list = h_addrs;
                                        return &h_hostent;
                                }
                        }
                }
        }
        h_errno = HOST_NOT_FOUND;
        return real_gethostbyaddr(addr, len, type);
}

/* ------------------------------------------------------------------ */
/* mkstemp family + realpath: path-generating libc internals           */
/* ------------------------------------------------------------------ */
/* The same internal-opens problem, one level up: mkstemp(3) and
 * friends generate a name and open it all inside the libc, through
 * calls that never cross the PLT, so the template lands on the HOST
 * path ("/var/lib/apt/lists/partial/xxx.XXXX" -> EACCES on Android,
 * which has no such directory) even though the app asked for a guest
 * path.  These hooks generate the name themselves and open the
 * translated path, leaving the guest-side template filled in as the
 * caller expects.  realpath(3) likewise: glibc/musl resolve each
 * component with internal lstat/readlink calls, so the guest root
 * resolution happens against the HOST root -- coreutils survives
 * because it carries its own canonicalizer, but every realpath(3)
 * caller inside the guest resolved against Android's / (ENOENT for
 * anything under /etc).  */

/* Fill the six X of a mkstemp-style template (keeping @suffix_len
 * trailing characters intact) with a fresh random candidate. */
static int temp_fill(char *tmpl, int suffix_len)
{
        size_t len = strlen(tmpl);
        static const char letters[] =
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        char *xxxx;
        unsigned r = (unsigned)time(NULL) ^
                     (unsigned)getpid() ^
                     (unsigned)(uintptr_t)&len;
        int i;

        if (suffix_len < 0 || len < 6 + (size_t)suffix_len) {
                errno = EINVAL;
                return -1;
        }
        xxxx = tmpl + len - 6 - (size_t)suffix_len;
        if (strcmp(xxxx, "XXXXXX") != 0) {
                errno = EINVAL;
                return -1;
        }
        for (i = 0; i < 6; i++) {
                r = r * 1103515245u + 12345u;
                xxxx[i] = letters[(r >> 16) % (sizeof(letters) - 1)];
        }
        return 0;
}

static int mkstemp_common(char *tmpl, int suffix_len, int extra_flags)
{
        int fd, try;

        if (tmpl == NULL) {
                errno = EINVAL;
                return -1;
        }
        if (temp_fill(tmpl, suffix_len) != 0)
                return -1;
        for (try = 0; try < 4096; try++) {
                char x[PATH_MAX];
                const char *host = xlate(x, sizeof(x), tmpl);

                fd = real_open(host, O_RDWR | O_CREAT | O_EXCL |
                                     extra_flags, 0600);
                if (fd >= 0)
                        return fd;
                if (errno != EEXIST)
                        return -1;
                if (temp_fill(tmpl, suffix_len) != 0)
                        return -1;
        }
        errno = EEXIST;
        return -1;
}

int mkstemp(char *tmpl)
{
        init_real_all_once();
        return mkstemp_common(tmpl, 0, 0);
}

int mkostemp(char *tmpl, int flags)
{
        init_real_all_once();
        return mkstemp_common(tmpl, 0, flags);
}

int mkstemps(char *tmpl, int suffix_len)
{
        init_real_all_once();
        return mkstemp_common(tmpl, suffix_len, 0);
}

int mkostemps(char *tmpl, int suffix_len, int flags)
{
        init_real_all_once();
        return mkstemp_common(tmpl, suffix_len, flags);
}

char *mkdtemp(char *tmpl)
{
        int try;

        init_real_all_once();
        if (tmpl == NULL || temp_fill(tmpl, 0) != 0)
                return NULL;
        for (try = 0; try < 4096; try++) {
                char x[PATH_MAX];
                const char *host = xlate(x, sizeof(x), tmpl);

                if (real_mkdir(host, 0700) == 0)
                        return tmpl;
                if (errno != EEXIST)
                        return NULL;
                if (temp_fill(tmpl, 0) != 0)
                        return NULL;
        }
        errno = EEXIST;
        return NULL;
}

char *mktemp(char *tmpl)
{
        int try;
        struct stat st;

        init_real_all_once();
        if (tmpl == NULL || temp_fill(tmpl, 0) != 0) {
                if (tmpl != NULL)
                        tmpl[0] = '\0';
                return tmpl;
        }
        for (try = 0; try < 4096; try++) {
                char x[PATH_MAX];
                const char *host = xlate(x, sizeof(x), tmpl);

                if (real_stat(host, &st) != 0 && errno == ENOENT)
                        return tmpl;
                if (temp_fill(tmpl, 0) != 0)
                        break;
        }
        tmpl[0] = '\0';
        return tmpl;
}

FILE *tmpfile(void)
{
        int try;

        init_real_all_once();
        for (try = 0; try < 4096; try++) {
                char tmpl[64] = "/tmp/tmpfXXXXXXXX";
                char x[PATH_MAX];
                const char *host = xlate(x, sizeof(x), tmpl);
                int fd = real_open(host, O_RDWR | O_CREAT | O_EXCL, 0600);

                if (fd >= 0) {
                        FILE *f = real_fdopen(fd, "w+b");

                        if (f == NULL) {
                                close(fd);
                                return NULL;
                        }
                        real_unlink(host);  /* tmpfile semantics */
                        return f;
                }
                if (errno != EEXIST)
                        return NULL;
        }
        errno = EEXIST;
        return NULL;
}

/* ---- realpath ------------------------------------------------------ */

/* User-space canonicalization with the translated lstat/readlink:
 * absolute guest paths resolve against the ROOTFS, relative ones
 * against the guest cwd (the host cwd with the root prefix stripped,
 * exactly what the getcwd hook presents). */
static char *npx_realpath(const char *path, char *resolved)
{
        char rest[PATH_MAX], buf[PATH_MAX], tbuf[PATH_MAX];
        char cwd[PATH_MAX];
        int nlinks = 0;

        if (path == NULL) {
                errno = EINVAL;
                return NULL;
        }
        if (path[0] == '\0') {
                errno = ENOENT;
                return NULL;
        }
        if (path[0] != '/') {
                char hostcwd[PATH_MAX];

                if (real_getcwd(hostcwd, sizeof(hostcwd)) == NULL)
                        return NULL;
                if (g_root_len > 0 &&
                    strncmp(hostcwd, g_root, g_root_len) == 0 &&
                    (hostcwd[g_root_len] == '/' ||
                     hostcwd[g_root_len] == '\0')) {
                        snprintf(cwd, sizeof(cwd), "%s",
                                 hostcwd[g_root_len] == '\0' ? "/"
                                                             : hostcwd + g_root_len);
                } else {
                        snprintf(cwd, sizeof(cwd), "%s", hostcwd);
                }
                snprintf(tbuf, sizeof(tbuf), "%s/%s", cwd, path);
        } else {
                snprintf(tbuf, sizeof(tbuf), "%s", path);
        }

        buf[0] = '/';
        buf[1] = '\0';
        snprintf(rest, sizeof(rest), "%s", tbuf);

        for (;;) {
                const char *p, *pend;
                size_t len, bl;
                char x[PATH_MAX];
                const char *host;
                struct stat st;

                while (rest[0] == '/')
                        memmove(rest, rest + 1, strlen(rest));
                if (rest[0] == '\0')
                        break;
                p = strpbrk(rest, "/");
                pend = p != NULL ? p : rest + strlen(rest);
                len = (size_t)(pend - rest);
                if (len == 1 && rest[0] == '.') {
                        memmove(rest, rest + 1, strlen(rest));
                        continue;
                }
                if (len == 2 && rest[0] == '.' && rest[1] == '.') {
                        char *slash = strrchr(buf, '/');

                        if (slash != buf)
                                *slash = '\0';
                        else
                                buf[1] = '\0';
                        memmove(rest, rest + 2, strlen(rest) - 1);
                        continue;
                }
                bl = strlen(buf);
                if (bl + len + 3 > sizeof(buf)) {
                        errno = ENAMETOOLONG;
                        return NULL;
                }
                if (bl > 1) {
                        buf[bl] = '/';
                        buf[bl + 1] = '\0';
                }
                strncat(buf, rest, len);

                host = xlate_follow(x, sizeof(x), buf);
                if (real_lstat(host, &st) != 0)
                        return NULL;
                if (S_ISLNK(st.st_mode)) {
                        char target[PATH_MAX], newrest[PATH_MAX];
                        ssize_t tl;

                        if (++nlinks > 40) {
                                errno = ELOOP;
                                return NULL;
                        }
                        tl = real_readlink(host, target, sizeof(target) - 1);
                        if (tl < 0)
                                return NULL;
                        target[tl] = '\0';
                        if (target[0] == '/') {
                                buf[0] = '/';
                                buf[1] = '\0';
                                snprintf(newrest, sizeof(newrest), "%s/%s",
                                         target, pend);
                        } else {
                                char *slash = strrchr(buf, '/');

                                if (slash != buf)
                                        *slash = '\0';
                                else
                                        buf[1] = '\0';
                                snprintf(newrest, sizeof(newrest), "%s/%s",
                                         target, pend);
                        }
                        snprintf(rest, sizeof(rest), "%s", newrest);
                        continue;
                }
                if (pend[0] != '\0' && !S_ISDIR(st.st_mode)) {
                        errno = ENOTDIR;
                        return NULL;
                }
                memmove(rest, rest + len, strlen(rest) - len + 1);
        }
        if (buf[1] == '\0')
                buf[1] = '\0';    /* "/" stays "/" */
        if (resolved == NULL)
                return strdup(buf);
        snprintf(resolved, PATH_MAX, "%s", buf);
        return resolved;
}

char *realpath(const char *path, char *resolved)
{
        init_real_all_once();
        if (g_root_len == 0)
                return real_realpath(path, resolved);
        return npx_realpath(path, resolved);
}

char *canonicalize_file_name(const char *path)
{
        init_real_all_once();
        if (g_root_len == 0)
                return real_realpath(path, NULL);
        return npx_realpath(path, NULL);
}



/* ------------------------------------------------------------------ */
/* execve: resolve shebang + PT_INTERP + guest symlinks, then reroute  */
/* through the guest loader so chained execs stay translated           */
/* ------------------------------------------------------------------ */

/* Does the host-side ELF file request a dynamic loader (PT_INTERP)?
 * On success the interpreter string is copied into @interp. */
static int elf_interp(const char *host_path, char *interp, size_t isz,
                      int *is_elf)
{
        unsigned char ehdr[64];
        unsigned char ph[56];
        uint64_t phoff, ioff, ifilesz;
        uint16_t phentsize, phnum;
        int fd, i, found;

        interp[0] = '\0';
        *is_elf = 0;
        fd = real_open(host_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
                return -1;      /* propagate the error via execve */
        if (pread(fd, ehdr, sizeof(ehdr), 0) != sizeof(ehdr)) {
                close(fd);
                return 0;       /* not an ELF (scripts handled elsewhere) */
        }
        if (memcmp(ehdr, "\x7f""ELF", 4) != 0) {
                close(fd);
                return 0;
        }
        *is_elf = (ehdr[4] == 2);       /* ELFCLASS64 only in the prototype */
        if (ehdr[4] != 2) {
                close(fd);
                return 0;
        }
        memcpy(&phoff, ehdr + 32, 8);
        memcpy(&phentsize, ehdr + 54, 2);
        memcpy(&phnum, ehdr + 56, 2);
        if (phentsize != 56 || phnum == 0 || phnum > 128) {
                close(fd);
                return 0;
        }
        found = 0;
        for (i = 0; i < phnum && !found; i++) {
                uint32_t ptype;
                if (pread(fd, ph, sizeof(ph), (off_t)phoff + (off_t)i * phentsize)
                    != sizeof(ph))
                        break;
                memcpy(&ptype, ph, 4);
                if (ptype == 3) { /* PT_INTERP */
                        memcpy(&ioff, ph + 8, 8);
                        memcpy(&ifilesz, ph + 32, 8);
                        if (ifilesz > isz - 1)
                                ifilesz = isz - 1;
                        if (ifilesz > 0 &&
                            pread(fd, interp, ifilesz, (off_t)ioff)
                                == (ssize_t)ifilesz)
                                interp[ifilesz] = '\0';
                        else
                                interp[0] = '\0';
                        found = 1;
                }
        }
        close(fd);
        return found;
}

/* Does the interpreter belong to the same libc family as the guest
 * loader?  Foreign-family interpreters (Android's bionic
 * /system/bin/linker64, a host tool bound into the guest) cannot be
 * loaded by the guest loader: rerouting them ended in relocation
 * errors against the wrong libc.  They must run natively instead --
 * exactly what the ptrace backend does with host binaries. */
static int interp_matches_loader(const char *interp)
{
        int musl_interp = strstr(interp, "ld-musl") != NULL;
        int glibc_interp = strstr(interp, "ld-linux") != NULL ||
                           strstr(interp, "ld64.so") != NULL;

        return g_guest_is_musl ? musl_interp : glibc_interp;
}

/* Parse "#!/interp [arg]" and report whether the file is a script.  */
static int resolve_shebang(const char *prog, char *interp, size_t isz,
                           char *iarg, size_t asz)
{
        char head[256];
        int fd;
        ssize_t n;
        char *nl, *sp, *end;

        fd = real_open(prog, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
                return -1;
        n = pread(fd, head, sizeof(head) - 1, 0);
        close(fd);
        if (n < 2 || head[0] != '#' || head[1] != '!')
                return 0;
        head[n] = '\0';
        nl = memchr(head, '\n', (size_t)n);
        if (nl != NULL)
                *nl = '\0';
        end = head + strlen(head);
        while (end > head + 2 && (end[-1] == ' ' || end[-1] == '\t'))
                *--end = '\0';
        sp = head + 2;
        while (*sp == ' ' || *sp == '\t')
                sp++;
        if (*sp == '\0')
                return 0;
        nl = sp;
        while (*nl != '\0' && *nl != ' ' && *nl != '\t')
                nl++;
        if (*nl != '\0') {
                char *a = nl + 1;
                *nl = '\0';
                while (*a == ' ' || *a == '\t')
                        a++;
                snprintf(iarg, asz, "%s", a);
        } else {
                iarg[0] = '\0';
        }
        snprintf(interp, isz, "%s", sp);
        return 1;
}

static char **build_loader_argv(const char *prog, char *const argv[])
{
        char **navv;
        int argc, i;
        int n = 0;
        int use_argv0;
        const char *applet = NULL;

        for (argc = 0; argv[argc] != NULL; argc++)
                ;
        navv = malloc(sizeof(char *) * (size_t)(argc + 5));
        if (navv == NULL)
                return NULL;
        navv[n++] = (char *)g_loader;

        use_argv0 = (strstr(g_loader, "ld-linux") != NULL && argv[0] != NULL);
        if (use_argv0) {
                /* glibc loader: restore the guest-visible argv[0] */
                navv[n++] = (char *)"--argv0";
                navv[n++] = argv[0];
        } else if (strcmp(base_name_of(prog), "busybox") == 0 &&
                   argv[0] != NULL &&
                   strcmp(base_name_of(argv[0]), "busybox") != 0) {
                /* busybox dispatch: the requested applet (basename of
                 * the original guest path) becomes busybox's argv[1] */
                applet = base_name_of(argv[0]);
        }
        navv[n++] = (char *)prog;
        if (applet != NULL)
                navv[n++] = (char *)applet;
        for (i = 1; i < argc; i++)
                navv[n++] = argv[i];
        navv[n] = NULL;
        return navv;
}

static int exec_loader_route(const char *prog, char *const argv[],
                             char *const envp[])
{
        char **navv = build_loader_argv(prog, argv);
        int saved;

        if (navv == NULL) {
                errno = ENOMEM;
                return -1;
        }
        dbg("exec via loader: %s %s", g_loader, prog);
        saved = errno;
        real_execve(g_loader, navv, envp);
        saved = errno;          /* execve failed; report through */
        free(navv);
        errno = saved;
        return -1;
}

/* Run a foreign-family (host) binary natively, like the ptrace
 * backend would: without our shim in LD_PRELOAD (it is built for the
 * guest libc, and the host binary's loader would preload it anyway --
 * the extracted shim's name does not matter, so drop the whole
 * variable; the launcher already replaced any user preload with our
 * shim) and without the guest library search path (host-namespace
 * dirs that would poison the host loader's search). */
static int exec_native_route(const char *prog, char *const argv[],
                             char *const envp[])
{
        char **nenv;
        int cnt, i, n, saved;

        for (cnt = 0; envp[cnt] != NULL; cnt++)
                ;
        nenv = malloc(sizeof(char *) * (size_t)(cnt + 1));
        if (nenv == NULL)
                return real_execve(prog, argv, envp);   /* best effort */
        n = 0;
        for (i = 0; i < cnt; i++) {
                if (strncmp(envp[i], "LD_PRELOAD=", 11) == 0)
                        continue;
                if (strncmp(envp[i], "LD_LIBRARY_PATH=", 16) == 0)
                        continue;
                nenv[n++] = envp[i];
        }
        nenv[n] = NULL;
        dbg("exec native (foreign interp): %s", prog);
        i = real_execve(prog, argv, nenv);
        saved = errno;
        free(nenv);
        errno = saved;
        return i;
}

static void nproot_unblock_sigsys(void);

/* Build the nproot self re-exec argument vector and a cleaned
 * environment (the shim's own LD_ and NPROOT_ entries stripped):
 *   nproot -r <rootfs> [-w <guest cwd>] [-0] -b /proc -b /dev -b /sys \
 *          [-b <user binds>] -- <path> [applet] <args...>
 * Only the busybox applet case keeps its old argv[0] (as the first
 * argument, the way the loader route inserts it); every other
 * mismatched argv[0] stays on the native route rather than guessing.
 * Used by exec_ptrace_reroute (execve) and the posix_spawn hooks. */
static int build_ptrace_spawn(const char *self, char ***out_argv,
                              char ***out_env, const char *path,
                              char *const argv[], char *const envp[])
{
        const char *binds = getenv("NPROOT_BINDS");
        char cwd[PATH_MAX], **nargv, **nenv;
        char *slash, *a0base, *pbase;
        size_t nb = 0, i, n, na, ne;

        if (self == NULL || self[0] != '/' || g_root_len == 0 ||
            real_access(self, X_OK) != 0)
                return -1;

        /* the guest cwd, host-side minus the root prefix (what the
         * getcwd hook presents); "/" when outside the rootfs */
        cwd[0] = '/';
        cwd[1] = '\0';
        if (real_getcwd(cwd, sizeof(cwd)) != NULL &&
            strncmp(cwd, g_root, g_root_len) == 0 &&
            (cwd[g_root_len] == '/' || cwd[g_root_len] == '\0')) {
                char guest[PATH_MAX];

                if (cwd[g_root_len] == '\0')
                        snprintf(guest, sizeof(guest), "/");
                else
                        snprintf(guest, sizeof(guest), "%s",
                                 cwd + g_root_len);
                snprintf(cwd, sizeof(cwd), "%s", guest);
        }

        if (binds != NULL)
                nb = strlen(binds) / 4 + 1;      /* upper bound: "a:b;" */

        for (na = 0; argv[na] != NULL; na++)
                ;
        for (ne = 0; envp[ne] != NULL; ne++)
                ;
        nargv = malloc(sizeof(char *) * (na + nb * 2 + 16));
        nenv = malloc(sizeof(char *) * (ne + 1));
        if (nargv == NULL || nenv == NULL) {
                free(nargv);
                free(nenv);
                return -1;
        }

        n = 0;
        nargv[n++] = (char *)self;
        nargv[n++] = (char *)"-r";
        nargv[n++] = (char *)g_root;
        if (cwd[0] == '/' && cwd[1] != '\0') {
                nargv[n++] = (char *)"-w";
                nargv[n++] = cwd;
        }
        if (g_fake_id0)
                nargv[n++] = (char *)"-0";
        nargv[n++] = (char *)"-b";
        nargv[n++] = (char *)"/proc";
        nargv[n++] = (char *)"-b";
        nargv[n++] = (char *)"/dev";
        nargv[n++] = (char *)"-b";
        nargv[n++] = (char *)"/sys";
        if (binds != NULL && binds[0] != '\0') {
                char *bcopy = strdup(binds);
                char *p = bcopy, *sep;

                if (bcopy != NULL) {
                        while (p != NULL && p[0] != '\0') {
                                sep = strchr(p, ';');
                                if (sep != NULL)
                                        *sep = '\0';
                                if (strchr(p, ':') != NULL) {
                                        nargv[n++] = (char *)"-b";
                                        nargv[n++] = p;
                                }
                                p = sep != NULL ? sep + 1 : NULL;
                        }
                }
        }
        nargv[n++] = (char *)"--";
        nargv[n++] = (char *)path;
        /* busybox applet dispatch: argv[0] naming an applet while the
         * program is busybox keeps working via the inserted argument
         * (the loader route does the same for musl guests) */
        a0base = argv[0] != NULL ? strrchr(argv[0], '/') : NULL;
        a0base = a0base != NULL ? a0base + 1 : argv[0];
        slash = strrchr(path, '/');
        pbase = slash != NULL ? slash + 1 : path;
        if (a0base != NULL && strcmp(a0base, pbase) != 0 &&
            strstr(pbase, "busybox") != NULL)
                nargv[n++] = argv[0];
        for (i = 1; argv[i] != NULL; i++)
                nargv[n++] = argv[i];
        nargv[n] = NULL;

        ne = 0;
        for (i = 0; envp[i] != NULL; i++) {
                if (strncmp(envp[i], "LD_", 3) == 0 ||
                    strncmp(envp[i], "NPROOT_", 7) == 0)
                        continue;
                nenv[ne++] = envp[i];
        }
        /* the re-entered nproot must supervise this static ELF with
         * the ptrace backend: proto would hand it to the guest loader
         * ("Not a valid dynamic program"), and the CLI's own static
         * detection stays OFF by design (deliberately-static initial
         * programs with host paths must keep their native proto
         * semantics, see the CI policy-helper tests). */
        {
                static char backend[] = "NPROOT_BACKEND=ptrace";

                nenv[ne++] = backend;
        }
        nenv[ne] = NULL;

        *out_argv = nargv;
        *out_env = nenv;
        return 0;
}

/* Re-enter through the nproot binary so the STATIC ELF guest gets the
 * ptrace backend (see the call site in do_execve). */
static int exec_ptrace_reroute(const char *path, char *const argv[],
                               char *const envp[])
{
        char **nargv, **nenv;
        int saved;

        if (build_ptrace_spawn(getenv("NPROOT_SELF"), &nargv, &nenv,
                               path, argv, envp) < 0)
                return -1;
        dbg("exec reroute to ptrace backend: %s (static ELF)", path);
        real_execve(nargv[0], nargv, nenv);
        saved = errno;        /* reached only when the exec failed */
        free(nargv);
        free(nenv);
        errno = saved;
        return -1;            /* exec failed: caller keeps the native route */
}

static int do_execve(const char *path, char *const argv[], char *const envp[])
{
        enum { MAX_SCRIPT_DEPTH = 5, SHEBANG_SIZE = 256 };
        static __thread char *nargv[4096];
        static __thread char pbuf[PATH_MAX];
        const char *prog;
        const char *script = path;
        char interp[PATH_MAX], relbuf[PATH_MAX];
        char script_interp[MAX_SCRIPT_DEPTH + 1][SHEBANG_SIZE];
        char script_arg[MAX_SCRIPT_DEPTH + 1][SHEBANG_SIZE];
        char *const *rest = (char *const *)argv;
        int is_elf, dyn;
        int depth;

        /* The new image inherits this mask through execve: leave SIGSYS
         * blocked here and the guest starts one blocked-window trap
         * away from a silent death, with its guard still unarmed. */
        nproot_unblock_sigsys();

        if (g_loader == NULL) {
                char buf[PATH_MAX];
                return real_execve(xlate_follow(buf, sizeof(buf), path),
                                   argv, envp);
        }

        /* A relative program (busybox ash execs "bin/...", apk execs
         * "lib/..."): resolve it against the guest cwd -- the host cwd
         * mirrors it -- so the translation below sees an absolute
         * guest path instead of falling back to a raw host exec. */
        if (path[0] != '/') {
                char cwd[PATH_MAX];
                const char *gcwd = "/";

                if (real_getcwd(cwd, sizeof(cwd)) != NULL && g_root_len > 0 &&
                    strncmp(cwd, g_root, g_root_len) == 0)
                        gcwd = cwd + g_root_len;
                if (gcwd[0] == '\0' || strcmp(gcwd, "/") == 0)
                        snprintf(relbuf, sizeof(relbuf), "/%s", path);
                else
                        snprintf(relbuf, sizeof(relbuf), "%s/%s", gcwd, path);
                prog = xlate(pbuf, sizeof(pbuf), relbuf);
        } else {
                prog = xlate(pbuf, sizeof(pbuf), path);
        }
        if (prog == NULL || prog[0] != '/')
                return real_execve(path, argv, envp);
        if (prog != pbuf)
                snprintf(pbuf, sizeof(pbuf), "%s", prog);
        prog = pbuf;

        /* resolve guest symlinks first: applet/loader links carry
         * guest-absolute targets the host kernel cannot follow */
        resolve_guest_links(pbuf, sizeof(pbuf));
        prog = pbuf;
        dbg("exec hook: translated to %s", prog);

        for (depth = 0; ; depth++) {
                char *name = script_interp[depth];
                char *arg = script_arg[depth];
                size_t argc = 0, first, prefix;
                int rc = resolve_shebang(prog, name, SHEBANG_SIZE,
                                         arg, SHEBANG_SIZE);
                if (rc < 0)
                        return real_execve(prog, rest, envp);   /* ENOENT etc */
                if (rc == 0)
                        break;
                if (depth == MAX_SCRIPT_DEPTH) {
                        errno = ELOOP;
                        return -1;
                }
                while (rest[argc] != NULL)
                        argc++;
                first = argc != 0;
                prefix = arg[0] != '\0' ? 3 : 2;
                if (argc - first >= sizeof(nargv) / sizeof(nargv[0]) - prefix) {
                        errno = E2BIG;
                        return -1;
                }

                /* Replace argv[0] and keep guest paths and each layer's
                 * argument alive independently of the translated path. */
                memmove(nargv + prefix, rest + first,
                        (argc - first + 1) * sizeof(nargv[0]));
                nargv[0] = name;
                if (prefix == 3)
                        nargv[1] = arg;
                nargv[prefix - 1] = (char *)script;
                rest = nargv;
                script = name;

                if (name[0] == '/')
                        reroot_guest_abs(pbuf, sizeof(pbuf), name);
                else
                        snprintf(pbuf, sizeof(pbuf), "%s", name);
                resolve_guest_links(pbuf, sizeof(pbuf));
                prog = pbuf;
        }
        dyn = elf_interp(prog, interp, sizeof(interp), &is_elf);
        dbg("exec hook: %s is_elf=%d dyn=%d interp=[%s]", prog, is_elf,
            dyn, interp);
        if (is_elf && dyn) {
                /* an unreadable interp keeps the old reroute behavior
                 * instead of failing differently than the kernel */
                if (interp[0] == '\0' || interp_matches_loader(interp))
                        return exec_loader_route(prog, rest, envp);
                return exec_native_route(prog, rest, envp);
        }
        /* Compatibility layer: a STATIC ELF cannot carry the
         * LD_PRELOAD translation -- apk's busybox triggers exited
         * with 127 and static Go/CGO-free programs read the HOST
         * /etc.  Re-enter through the nproot binary itself (the
         * launcher exports its path as NPROOT_SELF): the CLI sees a
         * guest without a dynamic loader and supervises it with the
         * ptrace backend instead, which translates static code too.
         * NPROOT_PTRACE_COMPAT=0 opts out (back to native exec). */
        if (is_elf && !dyn) {
                const char *opt = getenv("NPROOT_PTRACE_COMPAT");

                if ((opt == NULL || strcmp(opt, "0") != 0) &&
                    exec_ptrace_reroute(depth ? script : path, rest, envp) == 0)
                        return 0;       /* execve never returns on success */
        }
        return real_execve(prog, rest, envp);
}

int execve(const char *path, char *const argv[], char *const envp[])
{
        init_real_all_once();
        return do_execve(path, argv, envp);
}

int execv(const char *path, char *const argv[])
{
        init_real_all_once();
        return do_execve(path, argv, environ);
}

int execvp(const char *file, char *const argv[])
{
        char buf[PATH_MAX];
        const char *p;
        int seen_eacces = 0;

        init_real_all_once();
        if (file[0] == '\0') {
                errno = ENOENT;
                return -1;
        }

        /* a slash means a (relative) path, not a PATH search name --
         * musl and glibc agree; apk execs its triggers this way */
        if (strchr(file, '/') != NULL)
                return do_execve(file, argv, environ);

        /* Search each guest PATH component, including empty and relative
         * entries.  Only an unset PATH uses the libc default. */
        p = getenv("PATH");
        if (p == NULL)
#ifdef __GLIBC__
                p = "/bin:/usr/bin";
#else
                p = "/usr/local/bin:/bin:/usr/bin";
#endif
        for (;;) {
                const char *end = strchr(p, ':');
                size_t len = end != NULL ? (size_t)(end - p) : strlen(p);
                int n;

                if (len >= sizeof(buf))
                        n = -1;
                else if (len == 0)
                        n = snprintf(buf, sizeof(buf), "%s", file);
                else
                        n = snprintf(buf, sizeof(buf), "%.*s/%s",
                                     (int)len, p, file);
                if (n >= 0 && (size_t)n < sizeof(buf)) {
                        /* Loader and shebang routing can open an image
                         * without the kernel checking its execute bit. */
                        if (faccessat(AT_FDCWD, buf, X_OK, AT_EACCESS) == 0)
                                do_execve(buf, argv, environ);
                        if (errno == EACCES)
                                seen_eacces = 1;
                        else if (errno != ENOENT && errno != ENOTDIR)
                                return -1;
                }
                if (end == NULL)
                        break;
                p = end + 1;
        }
        errno = seen_eacces ? EACCES : ENOENT;
        return -1;
}

/* execl(3) family: musl resolves these to an internal execve with no
 * PLT hop, so a fork+execl child bypassed every hook above and exec'd
 * the raw guest path natively (ENOENT for anything only the rootfs
 * provides).  Collect the variadic argv and fall through the same
 * routing as execv/execvp. */
int execl(const char *path, const char *arg0, ...)
{
        char *argv[4096];
        va_list ap;
        size_t n = 1;

        init_real_all_once();
        argv[0] = (char *)arg0;
        if (arg0 != NULL) {
                va_start(ap, arg0);
                while (n < 4095) {
                        const char *a = va_arg(ap, const char *);

                        if (a == NULL)
                                break;
                        argv[n++] = (char *)a;
                }
                va_end(ap);
        }
        argv[n] = NULL;
        return execv(path, argv);
}

int execle(const char *path, const char *arg0, ...)
{
        char *argv[4096], *envbuf[4096];
        va_list ap;
        size_t n = 1, e = 0;

        init_real_all_once();
        argv[0] = (char *)arg0;
        va_start(ap, arg0);
        if (arg0 != NULL) {
                while (n < 4095) {
                        const char *a = va_arg(ap, const char *);

                        if (a == NULL)
                                break;
                        argv[n++] = (char *)a;
                }
        }
        while (e < 4095) {
                const char *v = va_arg(ap, const char *);

                if (v == NULL)
                        break;
                envbuf[e++] = (char *)v;
        }
        va_end(ap);
        argv[n] = NULL;
        envbuf[e] = NULL;
        return do_execve(path, argv, envbuf);
}

int execlp(const char *file, const char *arg0, ...)
{
        char *argv[4096];
        va_list ap;
        size_t n = 1;

        init_real_all_once();
        argv[0] = (char *)arg0;
        if (arg0 != NULL) {
                va_start(ap, arg0);
                while (n < 4095) {
                        const char *a = va_arg(ap, const char *);

                        if (a == NULL)
                                break;
                        argv[n++] = (char *)a;
                }
                va_end(ap);
        }
        argv[n] = NULL;
        return execvp(file, argv);
}

/* ------------------------------------------------------------------ */
/* execveat / fexecve: the fd-based exec family.  The kernel resolves  */
/* them without a path our hooks ever see, so resolve the fd back to  */
/* its (guest) path through /proc/self/fd and run the same routing.   */
/* ------------------------------------------------------------------ */
static char *fd_to_guest_path(int fd, char *buf, size_t sz)
{
        char link[48], host[PATH_MAX];
        ssize_t n;

        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        n = real_readlink(link, host, sizeof(host) - 1);
        if (n < 0)
                return NULL;
        host[n] = '\0';
        if (g_root_len > 0 && strncmp(host, g_root, g_root_len) == 0) {
                if (host[g_root_len] == '\0')
                    snprintf(buf, sz, "/");
                else
                    snprintf(buf, sz, "%s", host + g_root_len);
        } else {
                snprintf(buf, sz, "%s", host);  /* foreign file: native */
        }
        return buf;
}

int execveat(int dirfd, const char *path, char *const argv[],
             char *const envp[], int flags)
{
        char target[PATH_MAX], dirbuf[PATH_MAX];

        init_real_all_once();
        if (path == NULL) {
                errno = EFAULT;
                return -1;
        }
        if ((flags & AT_EMPTY_PATH) != 0 || path[0] == '\0') {
                if (fd_to_guest_path(dirfd, target, sizeof(target)) == NULL) {
                        errno = ENOENT;
                        return -1;
                }
                return do_execve(target, argv,
                                  envp != NULL ? envp : environ);
        }
        if (path[0] == '/')
                return do_execve(path, argv, envp != NULL ? envp : environ);
        /* relative to dirfd: /proc/self/fd/N gives the host directory */
        if (fd_to_guest_path(dirfd, dirbuf, sizeof(dirbuf)) == NULL) {
                errno = ENOENT;
                return -1;
        }
        if (strcmp(dirbuf, "/") == 0)
                snprintf(target, sizeof(target), "/%s", path);
        else
                snprintf(target, sizeof(target), "%s/%s", dirbuf, path);
        return do_execve(target, argv, envp != NULL ? envp : environ);
}

int fexecve(int fd, char *const argv[], char *const envp[])
{
        return execveat(fd, "", argv, envp, AT_EMPTY_PATH);
}

/* ------------------------------------------------------------------ */
/* system(3) / popen(3): glibc runs these through its own internal    */
/* spawn (no PLT hop through the hooked posix_spawn), so a raw host    */
/* /bin/sh would run unhooked.  Implement them on the fork-based      */
/* engine instead: the child execs through the hooks above.          */
/* ------------------------------------------------------------------ */
static int np_do_spawn(pid_t *pid, const char *path,
                       const posix_spawn_file_actions_t *acts,
                       const posix_spawnattr_t *attr, char *const argv[],
                       char *const envp[], int use_path);

int system(const char *command)
{
        char *argv[4];
        int st = -1;
        pid_t pid;
        int rc;

        init_real_all_once();
        if (command == NULL) {
                /* availability probe, like the real system() */
                return real_access("/bin/sh", X_OK) == 0;
        }
        argv[0] = (char *)"sh";
        argv[1] = (char *)"-c";
        argv[2] = (char *)command;
        argv[3] = NULL;
        rc = np_do_spawn(&pid, "/bin/sh", NULL, NULL, argv, environ, 1);
        if (rc != 0) {
                errno = rc;
                return -1;
        }
        if (waitpid(pid, &st, 0) < 0)
                return -1;
        return st;
}

struct np_popen {
        FILE *f;
        pid_t pid;
        struct np_popen *next;
};
static struct np_popen *np_popen_list;

FILE *popen(const char *command, const char *type)
{
        char *argv[4];
        struct np_popen *slot;
        int pfd[2];
        pid_t pid;
        int rc, r;

        init_real_all_once();
        if (command == NULL || type == NULL ||
            (type[0] != 'r' && type[0] != 'w') || type[1] != '\0') {
                errno = EINVAL;
                return NULL;
        }
        if (pipe(pfd) < 0)
                return NULL;
        argv[0] = (char *)"sh";
        argv[1] = (char *)"-c";
        argv[2] = (char *)command;
        argv[3] = NULL;
        pid = fork();
        if (pid < 0) {
                r = errno;
                close(pfd[0]);
                close(pfd[1]);
                errno = r;
                return NULL;
        }
        if (pid == 0) {
                if (type[0] == 'r') {
                        close(pfd[0]);
                        if (pfd[1] != STDOUT_FILENO) {
                                dup2(pfd[1], STDOUT_FILENO);
                                close(pfd[1]);
                        }
                } else {
                        close(pfd[1]);
                        if (pfd[0] != STDIN_FILENO) {
                                dup2(pfd[0], STDIN_FILENO);
                                close(pfd[0]);
                        }
                }
                execvp("sh", argv);        /* the hooked one: translated */
                _exit(127);
        }
        if (type[0] == 'r')
                close(pfd[1]);
        else
                close(pfd[0]);
        slot = malloc(sizeof(*slot));
        if (slot == NULL) {
                r = errno;
                if (type[0] == 'r')
                        close(pfd[0]);
                else
                        close(pfd[1]);
                errno = r;
                return NULL;
        }
        slot->f = fdopen(type[0] == 'r' ? pfd[0] : pfd[1], type);
        if (slot->f == NULL) {
                r = errno;
                free(slot);
                if (type[0] == 'r')
                        close(pfd[0]);
                else
                        close(pfd[1]);
                errno = r;
                return NULL;
        }
        slot->pid = pid;
        slot->next = np_popen_list;
        np_popen_list = slot;
        return slot->f;
}

int pclose(FILE *f)
{
        struct np_popen **pp, *p;
        int st = -1;

        for (pp = &np_popen_list; *pp != NULL; pp = &(*pp)->next) {
                if ((*pp)->f == f)
                        break;
        }
        if (*pp == NULL) {
                errno = EINVAL;
                return -1;
        }
        p = *pp;
        *pp = p->next;
        fclose(f);
        if (waitpid(p->pid, &st, 0) < 0) {
                free(p);
                return -1;
        }
        free(p);
        return st;
}

/* ------------------------------------------------------------------ */
/* process-creation windows: bracket fork/posix_spawn in the debug log */
/* ------------------------------------------------------------------ */

/* glibc masks every signal around the clone(2) inside fork() and
 * posix_spawn(), and force_sig() resets a blocked SIGSYS disposition
 * to SIG_DFL BEFORE delivering -- a trapped syscall in that window
 * kills the process silently.  These wrappers add no behavior; they
 * only mark the window so a death log ends between "window enter" and
 * "window exit rc=..." and the search narrows to the fork/spawn
 * internals.  vsnprintf under g_debug is safe here: the guest is
 * single-threaded at these call sites, so no malloc lock can be held. */

pid_t fork(void)
{
        pid_t rc;

        init_real_all_once();
        if (g_debug)
                dbg("process window enter: fork");
        if (real_fork == NULL) {
                errno = ENOSYS;
                return -1;
        }
        rc = real_fork();
        /* both sides: the child may have inherited a mid-window mask,
         * and the parent's own restore must never leave SIGSYS set */
        nproot_unblock_sigsys();
        if (g_debug)
                dbg("process window exit: fork rc=%d", (int)rc);
        return rc;
}

/* ------------------------------------------------------------------ */
/* posix_spawn / posix_spawnp, fork-based.                              */
/*                                                                     */
/* The libc spawn runs clone3(CLONE_VM|CLONE_VFORK) in its child --    */
/* exactly the syscall this shim must neutralize on Android (the host  */
/* seccomp policy kills it with SIGSYS; the launcher's compat patch    */
/* turns the guest-libc clone3 call sites into a raw -ENOSYS return,   */
/* which also bypasses glibc's "-1 plus errno" fallback protocol).     */
/* Either way real_posix_spawn fails with ENOSYS before the child      */
/* ever execs -- apk runs its busybox triggers through posix_spawnp,   */
/* hence the trigger's exit 127.                                       */
/*                                                                     */
/* So implement the spawn here: fork (a plain fork works under the     */
/* shim), apply the file actions and the portable attribute subset in  */
/* the child, then execve through the hooks above -- the loader route, */
/* the native route and the ptrace compat reroute for static ELFs all  */
/* apply unchanged.  A CLOEXEC pipe makes the parent return only once  */
/* the child has exec'd (or failed with the real errno).               */
/* ------------------------------------------------------------------ */
#define NP_SPAWN_RESETIDS   0x01
#define NP_SPAWN_SETPGROUP  0x02
#define NP_SPAWN_SETSIGDEF  0x04
#define NP_SPAWN_SETSIGMASK 0x08

#ifdef __GLIBC__
/* glibc librt/spawn_int.h layout, stable since 2.28 */
struct np_action {
        int tag;                        /* 0 close, 1 dup2, 2 open */
        union {
                struct { int fd; } a_close;
                struct { int fd, newfd; } a_dup2;
                struct { int fd; const char *path; int oflag;
                         mode_t mode; } a_open;
        } u;
};
struct np_file_actions {
        int allocated;
        int used;
        struct np_action *actions;
        int pad[16];
};
struct np_attr {
        short flags;
        pid_t pgrp;
        sigset_t sigdef;
        sigset_t sigmask;
        int pad[32];
};
#else
/* musl process/posix_spawn.c layout */
struct np_fdop {
        struct np_fdop *next, *prev;
        int cmd, fd, srcfd, oflag, mode;
        char *path;
};
struct np_file_actions {
        int pad0[2];
        struct np_fdop *actions;        /* head; applied tail-first */
        int pad[16];
};
struct np_attr {
        int flags;
        pid_t pgrp;
        sigset_t sigdef;
        sigset_t sigmask;
        int pad[32];
};
#endif

/* keep the outcome pipe out of the spawned program's fd table: an
 * action touching it re-dups it first (musl's own trick) */
static int np_protect(int p, int fd)
{
        int n;

        if (fd != p)
                return p;
        n = fcntl(p, F_DUPFD, 3);
        if (n < 0)
                return p;
        close(p);
        return n;
}

/* child-side: apply attributes, file actions, then exec.  Only
 * async-signal-safe calls until the execve.  Never returns. */
static void np_spawn_child(int p, const posix_spawn_file_actions_t *acts,
                           const posix_spawnattr_t *attr, int use_path,
                           const char *path, char *const argv[],
                           char *const envp[])
{
        const struct np_attr *at = (const struct np_attr *)attr;
        int ec, sig;

        if (attr != NULL && (at->flags & NP_SPAWN_SETPGROUP) != 0)
                setpgid(0, at->pgrp);
        if (attr != NULL && (at->flags & NP_SPAWN_RESETIDS) != 0) {
                setgid(getgid());
                setuid(getuid());
        }
        if (attr != NULL && (at->flags & NP_SPAWN_SETSIGDEF) != 0) {
                for (sig = 1; sig <= 64; sig++)
                        if (sigismember(&at->sigdef, sig) > 0)
                                signal(sig, SIG_DFL);
        }
        if (attr != NULL && (at->flags & NP_SPAWN_SETSIGMASK) != 0)
                sigprocmask(SIG_SETMASK, &at->sigmask, NULL);

        if (acts != NULL) {
#ifdef __GLIBC__
                const struct np_file_actions *fa =
                        (const struct np_file_actions *)acts;
                int i;

                for (i = 0; i < fa->used && i < fa->allocated; i++) {
                        const struct np_action *a = &fa->actions[i];

                        if (a->tag == 0) {
                                p = np_protect(p, a->u.a_close.fd);
                                close(a->u.a_close.fd);
                        } else if (a->tag == 1) {
                                p = np_protect(p, a->u.a_dup2.fd);
                                p = np_protect(p, a->u.a_dup2.newfd);
                                if (dup2(a->u.a_dup2.fd,
                                         a->u.a_dup2.newfd) < 0)
                                        goto fail;
                        } else if (a->tag == 2) {
                                p = np_protect(p, a->u.a_open.fd);
                                if (open(a->u.a_open.path, a->u.a_open.oflag,
                                         a->u.a_open.mode) < 0)
                                        goto fail;
                        }
                }
#else
                const struct np_file_actions *fa =
                        (const struct np_file_actions *)acts;
                struct np_fdop *op;

                if (fa->actions != NULL) {
                        for (op = fa->actions; op->next != NULL;
                             op = op->next)
                                ;
                        for (; op != NULL; op = op->prev) {
                                switch (op->cmd) {
                                case 1:         /* close */
                                        p = np_protect(p, op->fd);
                                        close(op->fd);
                                        break;
                                case 2:         /* dup2 */
                                        p = np_protect(p, op->srcfd);
                                        p = np_protect(p, op->fd);
                                        if (dup2(op->srcfd, op->fd) < 0)
                                                goto fail;
                                        break;
                                case 3:         /* open */
                                        p = np_protect(p, op->fd);
                                        if (open(op->path, op->oflag,
                                                 op->mode) < 0)
                                                goto fail;
                                        break;
                                case 4:         /* chdir */
                                        chdir(op->path);
                                        break;
                                case 5:         /* fchdir */
                                        fchdir(op->fd);
                                        break;
                                default:
                                        break;
                                }
                        }
                }
#endif
        }

        if (use_path)
                execvp(path, argv);
        else
                execve(path, argv,
                       envp != NULL ? envp : environ);

fail:
        ec = errno;
        write(p, &ec, sizeof(ec));
        _exit(127);
}

static int np_do_spawn(pid_t *pid, const char *path,
                       const posix_spawn_file_actions_t *acts,
                       const posix_spawnattr_t *attr, char *const argv[],
                       char *const envp[], int use_path)
{
        int pfd[2], ec;
        pid_t c;

        if (path == NULL || argv == NULL)
                return EINVAL;
        if (pipe2(pfd, O_CLOEXEC) < 0)
                return EAGAIN;
        c = fork();
        if (c < 0) {
                ec = errno;
                close(pfd[0]);
                close(pfd[1]);
                return ec;
        }
        if (c == 0) {
                close(pfd[0]);
                np_spawn_child(pfd[1], acts, attr, use_path, path, argv,
                               envp);
        }
        close(pfd[1]);
        ec = 0;
        if (read(pfd[0], &ec, sizeof(ec)) > 0) {
                /* the child's exec failed: reap it, report the errno */
                close(pfd[0]);
                waitpid(c, NULL, 0);
                return ec;
        }
        close(pfd[0]);
        if (pid != NULL)
                *pid = c;
        return 0;
}

int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *acts,
                const posix_spawnattr_t *attr,
                char *const argv[], char *const envp[])
{
        int rc;

        init_real_all_once();
        if (g_debug)
                dbg("process window enter: posix_spawn %s", path);
        rc = np_do_spawn(pid, path, acts, attr, argv, envp, 0);
        nproot_unblock_sigsys();
        if (g_debug)
                dbg("process window exit: posix_spawn rc=%d", rc);
        return rc;
}

int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *acts,
                 const posix_spawnattr_t *attr,
                 char *const argv[], char *const envp[])
{
        int rc;

        init_real_all_once();
        if (g_debug)
                dbg("process window enter: posix_spawnp %s", file);
        rc = np_do_spawn(pid, file, acts, attr, argv, envp, 1);
        nproot_unblock_sigsys();
        if (g_debug)
                dbg("process window exit: posix_spawnp rc=%d", rc);
        return rc;
}

/* ------------------------------------------------------------------ */
/* SIGSYS must never sit blocked: force_sig() then resets the          */
/* disposition to SIG_DFL and the next trap kills silently             */
/* ------------------------------------------------------------------ */

#ifndef SYS_rt_sigprocmask
#if defined(__x86_64__)
#define SYS_rt_sigprocmask 14
#elif defined(__aarch64__)
#define SYS_rt_sigprocmask 135
#endif
#endif

/* Raw kernel ABI: a libc sigset_t is misread across libc families,
 * and the guard's own rt_sigaction already goes through the same
 * 8-byte-mask convention.  Silent by design -- it runs on every
 * fork/spawn/exec and merely re-asserts the only invariant the
 * seccomp guard needs: SIGSYS deliverable. */
static void nproot_unblock_sigsys(void)
{
        unsigned long mask = 1UL << (SIGSYS - 1);
        struct {
                void *handler;
                unsigned long flags;
                void (*restorer)(void);
                unsigned long mask;
        } old;
        long r;

        syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &mask, NULL,
                sizeof(mask));
        /* Self-heal: force_sig() may already have reset the guard to
         * SIG_DFL during an all-blocked window -- invisible, since the
         * handler never ran.  A reset also leaves any queued SIGSYS
         * pending as a SIG_DFL kill that fires the moment the mask
         * clears.  Re-arming here makes that pending signal deliver
         * to the handler instead: the disposition is read at delivery
         * time, not at queue time. */
        memset(&old, 0, sizeof(old));
        r = syscall(SYS_rt_sigaction, SIGSYS, 0UL, &old,
                    sizeof(unsigned long));
        if (r == 0 && old.handler != (void *)seccomp_sigsys_emulate)
                ksigaction(SIGSYS, seccomp_sigsys_emulate,
                           KSA_SIGINFO | KSA_NODEFER);
}

/* Programs block signals for good reasons (bash around command
 * substitution, runtimes around thread creation); glibc does the same
 * inside its own fork/spawn windows.  A seccomp trap delivered in any
 * such window is force_sig()ed to SIG_DFL first -- silent death, no
 * handler, no log.  Interpose the public mask entry points and strip
 * SIGSYS from every block request.  glibc-internal callers bypass the
 * PLT, which is fine: the census-verified stub hardening covers their
 * syscall sites, and the fork/spawn wrappers above unblock after
 * every window.  Each actual strip is logged at debug level, so the
 * next silent-death log names the would-be blocker for free.
 * sigdelset/memcmp are pure memory arithmetic: async-signal-safe. */

int sigprocmask(int how, const sigset_t *set, sigset_t *oldset)
{
        sigset_t stripped;

        init_real_all_once();
        if (set != NULL && real_sigprocmask != NULL &&
            (how == SIG_BLOCK || how == SIG_SETMASK)) {
                memcpy(&stripped, set, sizeof(stripped));
                sigdelset(&stripped, SIGSYS);
                if (memcmp(&stripped, set, sizeof(stripped)) != 0) {
                        dbg("sigprocmask: stripped SIGSYS (how=%d)",
                            how);
                        set = &stripped;
                }
        }
        if (real_sigprocmask == NULL) {
                errno = ENOSYS;
                return -1;
        }
        return real_sigprocmask(how, set, oldset);
}

int pthread_sigmask(int how, const sigset_t *set, sigset_t *oldset)
{
        sigset_t stripped;

        init_real_all_once();
        if (set != NULL && real_pthread_sigmask != NULL &&
            (how == SIG_BLOCK || how == SIG_SETMASK)) {
                memcpy(&stripped, set, sizeof(stripped));
                sigdelset(&stripped, SIGSYS);
                if (memcmp(&stripped, set, sizeof(stripped)) != 0) {
                        dbg("pthread_sigmask: stripped SIGSYS "
                            "(how=%d)", how);
                        set = &stripped;
                }
        }
        if (real_pthread_sigmask == NULL) {
                errno = ENOSYS;
                return -1;
        }
        return real_pthread_sigmask(how, set, oldset);
}

/* ------------------------------------------------------------------ */
/* The generic syscall() door: here x8/w8 comes from a register, so no */
/* static matcher can harden the site -- interpose the symbol instead. */
/* ------------------------------------------------------------------ */

/* The guard's own raw calls (rt_sigaction / rt_sigprocmask / the
 * sigreturn stub) must never route back into this door: always let
 * the signal-management numbers through, armed or not. */
static int syscall_always_raw(long nr)
{
#if defined(__x86_64__)
        return nr == 13 || nr == 14 || nr == 15;
#elif defined(__aarch64__)
        return nr == 134 || nr == 135 || nr == 139;
#else
        return 0;
#endif
}

long syscall(long number, ...)
{
        va_list ap;
        long a[6], i;

        init_real_all_once();
        if (real_syscall == NULL) {
                errno = ENOSYS;
                return -1;
        }
        /* Census probes run through this very symbol BEFORE the shield
         * arms (shield_mark sets the flag only after a verified list
         * exists), so arming the door cannot starve the census. */
        if (__atomic_load_n(&g_shield_armed, __ATOMIC_ACQUIRE) &&
            !syscall_always_raw(number) &&
            shield_is_blocked((unsigned)number)) {
                dbg("syscall(%ld) denied at the generic door "
                    "(blocked nr)", number);
                errno = ENOSYS;
                return -1;
        }
        va_start(ap, number);
        for (i = 0; i < 6; i++)
                a[i] = va_arg(ap, long);
        va_end(ap);
#ifdef SYS_statx
        /* libuv uses syscall(SYS_statx, ...), not the libc statx symbol.
         * Preserve AT_EMPTY_PATH here as well. */
        if (number == SYS_statx && g_root_len != 0 && a[1] != 0) {
                const char *path = (const char *)a[1];
                char buf[PATH_MAX];
                long rc;

                if (a[2] & AT_SYMLINK_NOFOLLOW)
                        path = xlate(buf, sizeof(buf), path);
                else
                        path = xlate_follow(buf, sizeof(buf), path);
                rc = real_syscall(number, a[0], path, a[2], a[3], a[4]);
#ifdef __GLIBC__
                if (rc == 0 && g_fake_id0) {
                        struct statx *st = (struct statx *)a[4];

                        st->stx_uid = st->stx_gid = 0;
                }
#endif
                return rc;
        }
#endif
        if (number == SYS_execve && a[0] != 0) {
                /* route the raw syscall through the same exec hooks
                 * (static binaries, Go runtimes) */
                do_execve((const char *)a[0], (char *const *)a[1],
                          (char *const *)a[2]);
                return -1;        /* exec failed inside the hook */
        }
        if (number == SYS_execveat && a[1] != 0) {
                execveat((int)a[0], (const char *)a[1],
                         (char *const *)a[2], (char *const *)a[3],
                         (int)a[4]);
                return -1;
        }
        return real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}
