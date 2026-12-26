#!/bin/sh
# Smoke tests for the nproot LD_PRELOAD prototype (route D, no ptrace).
#
#   ROOTFS=/path/to/glibc-rootfs ./run-tests.sh
#
# The rootfs must be the same architecture as the host and must use
# the same libc family as the shim build (glibc by default).  See
# README.md for downloading ubuntu-base / alpine-minirootfs.
#
# Tests:
#   t1  isolation:      guest /etc/hostname is the rootfs one
#   t2  root listing:   guest ls / shows the rootfs content
#   t3  exec chain:     guest sh -c 'cat ...' works (execve reroute)
#   t3b shebang argv:   execve passes the script and original arguments
#   t4  stat:           guest stat /bin/ls works
#   t5  no ptrace:      TracerPid of the guest process is 0
#   t6  ptrace compare: the ptrace backend shows TracerPid != 0
#   t7  os-release:     guest /etc/os-release is the rootfs one
#   t8  seccomp guard:  a clone3-killing filter (the Android app
#                       seccomp policy) no longer SIGSYS-kills a
#                       threaded glibc guest; the shim emulates ENOSYS
#   t9  foreign libc:   a host binary bound into the guest runs
#                       natively (never through the guest loader)
#   t10 glibc boot:     guest /bin/bash starts (heavy glibc init)
#   t11 guest PATH:     the guest gets a distro-standard PATH, never
#                       the inherited host one (the "apt in Alpine"
#                       fix)
#   t12 host leak:      TMPDIR/LD_PRELOAD/LD_LIBRARY_PATH entries
#                       under the Termux prefix are dropped
#   t13 keep-env:       NPROOT_KEEP_ENV=1 disables the isolation
#   t18 execvp PATH:    preserves empty/relative components and honors
#                       an explicitly set PATH

set -u

# resolve everything relative to this script so the suite can run
# from any working directory
SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

ROOTFS=${ROOTFS:?set ROOTFS=/path/to/rootfs}
LITE=${LITE:-$SELF_DIR/launcher/nproot-lite}
PTRACE_NPROOT=${PTRACE_NPROOT:-$SELF_DIR/../src/nproot}

pass=0; fail=0; skipped=0

report() {      # report <PASS|FAIL|SKIP> <name> <detail>
        printf '%-4s %-16s %s\n' "$1" "$2" "$3"
        case "$1" in
        PASS) pass=$((pass + 1)) ;;
        FAIL) fail=$((fail + 1)) ;;
        *)    skipped=$((skipped + 1)) ;;
        esac
}

guest() {       # run a command inside the rootfs via the prototype
        "$LITE" -r "$ROOTFS" -- "$@"
}

guest_root() {   # same, with the fake-root identity (-0 semantics)
        NPROOT_FAKEID0=1 "$LITE" -r "$ROOTFS" -- "$@"
}

expect_file_content() { # expect_file_content <host-file> <guest-cmd...>
        local got want hostfile="$1"
        shift
        got=$(guest "$@" 2>/dev/null)
        want=$(cat "$hostfile")
        if [ -n "$want" ] && [ "$got" = "$want" ]; then
                return 0
        fi
        return 1
}

# --- t1 isolation: /etc/hostname comes from the rootfs -----------------
if [ -f "$ROOTFS/etc/hostname" ]; then
        if expect_file_content "$ROOTFS/etc/hostname" /bin/cat /etc/hostname; then
                report PASS t1-isolation "/etc/hostname served from rootfs"
        else
                got=$(guest /bin/cat /etc/hostname 2>&1)
                report FAIL t1-isolation "got '$got'"
        fi
else
        report SKIP t1-isolation "rootfs has no /etc/hostname"
fi

# --- t2 root listing ----------------------------------------------------
out=$(guest /bin/ls / 2>/dev/null)
if printf '%s' "$out" | grep -q usr && printf '%s' "$out" | grep -q bin; then
        report PASS t2-ls-root "ls / lists the rootfs root"
else
        report FAIL t2-ls-root "unexpected: $(printf '%s' "$out" | head -2 | tr '\n' ' ')"
fi

# --- t3 exec chain (execve reroute through the guest loader) -----------
if [ -f "$ROOTFS/etc/hostname" ]; then
        if expect_file_content "$ROOTFS/etc/hostname" /bin/sh -c 'cat /etc/hostname'; then
                report PASS t3-exec-chain "sh -c 'cat ...' (chained execve)"
        else
                got=$(guest /bin/sh -c 'cat /etc/hostname' 2>&1)
                report FAIL t3-exec-chain "got '$got'"
        fi
else
        report SKIP t3-exec-chain "rootfs has no /etc/hostname"
fi

# --- t3b shebang argv through an explicit execve -------------------------
# dpkg passes the action (such as "upgrade") as the first argument.
# A shebang must discard the caller's argv[0], not the action.
if command -v cc >/dev/null 2>&1; then
        t3dir=$(mktemp -d "$ROOTFS/tmp/nproot-shebang.XXXXXX") || exit 1
        t3bin="$t3dir/execve-probe"
        t3script="$t3dir/print-args"
        t3guest="/tmp/${t3dir##*/}"
        cat > "$t3dir/execve-probe.c" <<'EOF'
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
        char *args[] = { "caller-argv0", "upgrade", "old-version",
                         "new-version", 0 };
        if (argc != 3 || chdir(argv[1]) != 0)
                return 112;
        execve(argv[2], args, environ);
        if (errno == ELOOP && argv[2][0] == '.' ) {
                puts("ELOOP");
                return 0;
        }
        perror("execve");
        return 111;
}
EOF
        cat > "$t3script" <<'EOF'
#!/bin/sh
printf '%s|%s|%s|%s\n' "$0" "$1" "$2" "$3"
EOF
        printf '#!/bin/sh\t-e\t \n' > "$t3dir/interpreter"
        cat >> "$t3dir/interpreter" <<'EOF'
case $- in *e*) ;; *) exit 1 ;; esac
printf '%s|%s|%s|%s|%s|%s\n' "$0" "$1" "$2" "$3" "$4" "$5"
EOF
        printf '#!%s/interpreter\t one two\t \n' "$t3guest" > "$t3dir/nested"
        printf '#!%s/loop\n' "$t3guest" > "$t3dir/loop"
        chmod +x "$t3script" "$t3dir/interpreter" "$t3dir/nested" "$t3dir/loop"
        if ${SHEBANG_CC:-cc} -O2 "$t3dir/execve-probe.c" -o "$t3bin"; then
                check_shebang() {
                        if out=$(guest "$t3guest/execve-probe" "$t3guest" "$1" 2>&1) &&
                           [ "$out" = "$2" ]; then
                                report PASS t3b-shebang-argv "$1"
                        else
                                report FAIL t3b-shebang-argv "$1: expected '$2', got '$out'"
                        fi
                }
                check_shebang "$t3guest/print-args" \
                        "$t3guest/print-args|upgrade|old-version|new-version"
                check_shebang ./nested \
                        "$t3guest/interpreter|one two|./nested|upgrade|old-version|new-version"
                check_shebang ./loop ELOOP
        else
                report SKIP t3b-shebang-argv "host compiler cannot build the probe"
        fi
        rm -f "$t3bin" "$t3dir/execve-probe.c" "$t3script" \
                "$t3dir/interpreter" "$t3dir/nested" "$t3dir/loop"
        rmdir "$t3dir"
else
        report SKIP t3b-shebang-argv "host compiler unavailable"
fi

# --- t4 stat ------------------------------------------------------------
if out=$(LD_BIND_NOW=1 guest /bin/stat -c '%s:%i' /bin/ls 2>&1); then
        want=$(stat -c '%s:%i' "$ROOTFS/bin/ls") || exit 1
        if [ "$out" = "$want" ]; then
                report PASS t4-stat "stat returned guest size and inode"
        else
                report FAIL t4-stat "expected $want, got $out"
        fi
else
        report FAIL t4-stat "stat /bin/ls failed (rc=$?): $out"
fi

# A host path with the same name would mask a missing translation.
fsdir=$(mktemp -d "$ROOTFS/tmp/apt-archives.XXXXXX") || exit 1
if out=$(guest /bin/stat -f "/tmp/${fsdir##*/}/" 2>&1); then
        report PASS t4-statfs "filesystem stats on a guest-only directory"
else
        report FAIL t4-statfs "$out"
fi
rmdir "$fsdir"

# --- t5 no-ptrace proof: TracerPid == 0 ---------------------------------
guest /bin/sh -c 'sleep 4' &
gpid=$!
sleep 1
if [ -r "/proc/$gpid/status" ]; then
        tp=$(awk '/^TracerPid:/{print $2}' "/proc/$gpid/status" 2>/dev/null)
        if [ "$tp" = "0" ]; then
                report PASS t5-no-ptrace "TracerPid of guest = 0"
        else
                report FAIL t5-no-ptrace "TracerPid = $tp"
        fi
else
        report SKIP t5-no-ptrace "guest process vanished too fast"
fi
wait "$gpid" 2>/dev/null

# --- t6 contrast: the ptrace backend DOES show a tracer -----------------
if [ -x "$PTRACE_NPROOT" ]; then
        # The guest of the ptrace backend is a forked child, so read the
        # tracer pid from inside the guest (/proc is bound for that).
        # NPROOT_BACKEND=ptrace must be forced explicitly: since the
        # no-ptrace backend became the default, an unforced run would
        # silently take the proto route and report TracerPid = 0.
        tp=$(env NPROOT_BACKEND=ptrace "$PTRACE_NPROOT" -r "$ROOTFS" -b /proc /bin/sh \
                -c 'cat /proc/self/status' 2>/dev/null | awk '/^TracerPid:/{print $2}')
        if [ -n "$tp" ] && [ "$tp" != "0" ]; then
                report PASS t6-ptrace-contrast "ptrace backend: guest TracerPid = $tp"
        else
                report SKIP t6-ptrace-contrast "guest TracerPid = $tp (backend not tracing?)"
        fi
else
        report SKIP t6-ptrace-contrast "build src/nproot first for the comparison"
fi

# --- t7 os-release -------------------------------------------------------
if [ -f "$ROOTFS/etc/os-release" ]; then
        want_id=$(grep -E '^ID=' "$ROOTFS/etc/os-release" | head -1)
        got_id=$(guest /bin/cat /etc/os-release 2>/dev/null | grep -E '^ID=' | head -1)
        if [ -n "$want_id" ] && [ "$got_id" = "$want_id" ]; then
                report PASS t7-os-release "$got_id"
        else
                report FAIL t7-os-release "got '$got_id', want '$want_id'"
        fi
else
        report SKIP t7-os-release "rootfs has no /etc/os-release"
fi

# --- t8 seccomp TRAP -> ENOSYS emulation (the glibc-on-Android fix) -----
# Android's app seccomp filter answers clone3(2) with SECCOMP_RET_TRAP
# and the kernel turns that into SIGSYS, killing the guest ("Unknown
# signal 31").  The shim must emulate -ENOSYS so glibc's pthread_create
# falls back to clone(2).  A tiny helper installs exactly that filter
# and execs the main binary; the guest program creates a thread.
# Needs a glibc rootfs (musl never calls clone3), cc and src/nproot.
if [ ! -x "$PTRACE_NPROOT" ] || ! command -v cc >/dev/null 2>&1; then
        report SKIP t8-seccomp "needs cc and a built src/nproot"
elif ls "$ROOTFS"/lib*/ld-linux-* >/dev/null 2>&1 || \
      ls "$ROOTFS"/usr/lib*/ld-linux-* >/dev/null 2>&1 || \
      ls "$ROOTFS"/lib64/ld-linux-* >/dev/null 2>&1; then
        t8dir=$(mktemp -d)
        trap_rm() { rm -rf "$t8dir"; rm -f "$ROOTFS/bin/t-seccomp"; }
        # A static-pie guest program would dodge the loader route; the
        # dynamic one below links against the host glibc, which must
        # not be newer than the rootfs's (CI: ubuntu-base 22.04 fits).
        cat > "$t8dir/traphelper.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

static int install_filter(struct sock_fprog *prog)
{
        /* seccomp(2) where available; prctl(2) where the calling
         * environment blocks that syscall (container sandboxes). */
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, prog) == 0)
                return 0;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
                return -1;
        return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog, 0, 0);
}

int main(int argc, char **argv)
{
        struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                         offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 435 /* clone3 */, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {
                .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
                .filter = filter,
        };

        if (argc < 2)
                return 2;
        if (install_filter(&prog) != 0) {
                perror("seccomp");
                return 2;
        }
        execvp(argv[1], argv + 1);
        perror("execvp");
        return 3;
}
EOF
        cat > "$t8dir/t-seccomp.c" <<'EOF'
#include <pthread.h>
#include <stdio.h>

static void *spin(void *arg)
{
        (void)arg;
        return NULL;
}

int main(void)
{
        pthread_t t;

        if (pthread_create(&t, NULL, spin, NULL) != 0) {
                puts("thread-create-failed");
                return 1;
        }
        pthread_join(t, NULL);
        puts("seccomp-guard-ok");
        return 0;
}
EOF
        if cc -O2 -o "$t8dir/traphelper" "$t8dir/traphelper.c" && \
           cc -O2 -pthread -o "$t8dir/t-seccomp" "$t8dir/t-seccomp.c"; then
                cp "$t8dir/t-seccomp" "$ROOTFS/bin/t-seccomp"
                # control: the guest thread program passes without the filter
                if ! out=$(env NPROOT_SHIM="$SELF_DIR/preload/libnproot.so" \
                        "$PTRACE_NPROOT" -r "$ROOTFS" /bin/t-seccomp 2>/dev/null); then
                        report SKIP t8-seccomp "guest thread program itself failed: $out"
                        trap_rm
                else
                        out=$(env NPROOT_SHIM="$SELF_DIR/preload/libnproot.so" \
                                "$t8dir/traphelper" "$PTRACE_NPROOT" \
                                -r "$ROOTFS" /bin/t-seccomp 2>/dev/null)
                        st=$?
                        if [ "$out" = "seccomp-guard-ok" ] && [ "$st" -eq 0 ]; then
                                report PASS t8-seccomp "clone3 TRAP emulated as ENOSYS"
                        else
                                report FAIL t8-seccomp "under filter: '$out' (status $st)"
                        fi
                        trap_rm
                fi
        else
                report SKIP t8-seccomp "cannot build the seccomp helpers here"
                rm -rf "$t8dir"
        fi
else
        report SKIP t8-seccomp "musl rootfs: no clone3 probe to simulate"
fi

# --- t8b the full Android app-filter danger list -------------------------
# The Android app seccomp policy TRAPs every syscall outside bionic's
# set.  For a glibc guest the lethal probes are set_robust_list (the
# guest dynamic loader issues it before any constructor can arm the
# shim's SIGSYS guard; the launcher patches it out of loader+libc
# copies -- NPROOT_SECCOMP_COMPAT=1 forces that on a non-Android
# host), rseq (GLIBC_TUNABLES), clone3 (shim instruction patch) and
# close_range/openat2/faccessat2 (shim SIGSYS->ENOSYS handler).  The
# filter is installed by a guest-side helper, so the host binary stays
# outside the filter -- exactly the Termux device topology.
if [ ! -x "$PTRACE_NPROOT" ] || ! command -v cc >/dev/null 2>&1; then
        report SKIP t8b-android "needs cc and a built src/nproot"
elif ls "$ROOTFS"/lib*/ld-linux-* >/dev/null 2>&1 || \
      ls "$ROOTFS"/usr/lib*/ld-linux-* >/dev/null 2>&1 || \
      ls "$ROOTFS"/lib64/ld-linux-* >/dev/null 2>&1; then
        t8bdir=$(mktemp -d)
        cat > "$t8bdir/androidsim.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

static int install_filter(struct sock_fprog *prog)
{
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, prog) == 0)
                return 0;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
                return -1;
        return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog, 0, 0);
}

int main(int argc, char **argv)
{
        /* the documented danger list; the numbers come from the
         * compile-time macros so the helper works on any arch */
        static const unsigned long nrs[] = {
                SYS_set_robust_list, SYS_rseq, SYS_clone3,
                SYS_close_range, SYS_openat2, SYS_faccessat2,
        };
        struct sock_filter filter[3 + sizeof(nrs) / sizeof(nrs[0])];
        unsigned long i;
        int flen = 0;
        struct sock_fprog prog;

        if (argc < 2)
                return 2;
        filter[flen++] = (struct sock_filter)BPF_STMT(
                BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        for (i = 0; i < sizeof(nrs) / sizeof(nrs[0]); i++) {
                /* jump at filter index 1+i, TRAP sits at index
                 * nr_count+1; jt/jf are relative to the next insn */
                int jt = (int)(sizeof(nrs) / sizeof(nrs[0]) - i - 1);
                int jf = (i == sizeof(nrs) / sizeof(nrs[0]) - 1) ? 1 : 0;

                filter[flen++] = (struct sock_filter)BPF_JUMP(
                        BPF_JMP | BPF_JEQ | BPF_K, nrs[i], jt, jf);
        }
        filter[flen++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                                                      SECCOMP_RET_TRAP);
        filter[flen++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                                                      SECCOMP_RET_ALLOW);
        prog.len = (unsigned short)flen;
        prog.filter = filter;
        if (install_filter(&prog) != 0) {
                perror("seccomp");
                return 2;
        }
        execvp(argv[1], argv + 1);
        perror("execvp");
        return 3;
}
EOF
        if cc -O2 -o "$t8bdir/androidsim" "$t8bdir/androidsim.c"; then
                cp "$t8bdir/androidsim" "$ROOTFS/bin/t8sim"
                out=$(env NPROOT_SECCOMP_COMPAT=1 \
                        NPROOT_SHIM="$SELF_DIR/preload/libnproot.so" \
                        "$PTRACE_NPROOT" -r "$ROOTFS" -- \
                        /bin/t8sim /bin/bash -c 'echo full-filter-ok' \
                        2>"$t8bdir/stderr")
                st=$?
                if [ "$out" = "full-filter-ok" ] && [ "$st" -eq 0 ] && \
                   grep -q 'Android seccomp' "$t8bdir/stderr"; then
                        report PASS t8b-android "the full danger list no longer kills a glibc guest"
                else
                        report FAIL t8b-android "under filter: '$out' (status $st)"
                fi
                rm -f "$ROOTFS/bin/t8sim"
        else
                report SKIP t8b-android "cannot build the filter helper here"
        fi
        rm -rf "$t8bdir"
else
        report SKIP t8b-android "musl rootfs: nothing on the danger list"
fi

# --- t9 foreign-libc host binary runs natively -------------------------
# The ptrace backend never reroutes host binaries through the guest
# loader; the shim must likewise pass through ELFs whose interpreter
# belongs to another libc family (bionic on Android, host glibc for a
# musl guest).  Rerouting used to end in guest-loader relocation
# errors -- the "apt crashes inside Alpine" failure.
HOST_ECHO=${HOST_ECHO:-/bin/echo}
if [ -x "$HOST_ECHO" ]; then
        got=$(NPROOT_BINDS="${HOST_ECHO%/*}:/host-bin" \
                guest /bin/sh -c '/host-bin/echo host-native-ok')
        if [ "$got" = "host-native-ok" ]; then
                report PASS t9-foreign-libc "host binary exec'd natively"
        else
                report FAIL t9-foreign-libc "got '$got'"
        fi
else
        report SKIP t9-foreign-libc "no host $HOST_ECHO"
fi

# --- t10 glibc boot: bash runs its full startup ------------------------
# bash pulls in more of the libc than the other tests (locale,
# faccessat2, etc.); on Android this rides the seccomp guard.
if [ -x "$ROOTFS/bin/bash" ]; then
        if guest /bin/bash -c 'echo glibc-bash-ok' 2>/dev/null | \
                        grep -q glibc-bash-ok; then
                report PASS t10-glibc-bash "bash started in the guest"
        else
                got=$(guest /bin/bash -c 'echo glibc-bash-ok' 2>&1)
                report FAIL t10-glibc-bash "got '$got'"
        fi
else
        report SKIP t10-glibc-bash "rootfs has no /bin/bash"
fi

# --- t11 guest PATH isolation -------------------------------------------
# The inherited host PATH must not reach the guest: a Termux PATH made
# "apt" inside an Alpine guest resolve to the host's bionic binary
# (relocation failure storm).  Like a container runtime, nproot hands
# the guest a distro-standard PATH instead.  Runs the main binary:
# the isolation lives in the launcher, not in the shim.
GUEST_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if [ -x "$PTRACE_NPROOT" ]; then
        out=$(env PATH="/data/data/com.termux/files/usr/bin:/system/bin" \
                "$PTRACE_NPROOT" -r "$ROOTFS" /bin/sh -c 'echo $PATH' 2>/dev/null)
        if [ "$out" = "$GUEST_PATH" ]; then
                report PASS t11-guest-path "guest PATH is the distro-standard one"
        else
                report FAIL t11-guest-path "got '$out'"
        fi
else
        report SKIP t11-guest-path "build src/nproot first"
fi

# --- t12 host leak: TMPDIR / LD_* under the Termux prefix ---------------
# Guest temp files belong to the guest /tmp, and bionic host libraries
# must stay out of the guest loader.  Under the proto backend the shim
# and the guest lib dirs legitimately replace LD_PRELOAD/
# LD_LIBRARY_PATH, so the assertion is: nothing under the Termux
# prefix survives, and TMPDIR is gone.
if [ -x "$PTRACE_NPROOT" ]; then
        out=$(env TMPDIR=/data/data/com.termux/files/usr/tmp \
                LD_PRELOAD=/data/data/com.termux/files/usr/lib/libtermux-exec.so \
                LD_LIBRARY_PATH=/data/data/com.termux/files/usr/lib \
                "$PTRACE_NPROOT" -r "$ROOTFS" /bin/sh -c \
                'printf "%s|%s|%s" "$TMPDIR" "$LD_PRELOAD" "$LD_LIBRARY_PATH"' 2>/dev/null)
        tmp_part=$(printf '%s' "$out" | cut -d'|' -f1)
        if [ "$tmp_part" = "" ] && \
           ! printf '%s' "$out" | grep -q "/data/data/com.termux"; then
                report PASS t12-no-host-leak "TMPDIR dropped, LD_* free of the host prefix"
        else
                report FAIL t12-no-host-leak "got '$out'"
        fi
else
        report SKIP t12-no-host-leak "build src/nproot first"
fi

# --- t13 escape hatch: NPROOT_KEEP_ENV=1 --------------------------------
# The isolation is the default, but a user who deliberately wants the
# host environment inside the container gets it back verbatim.
if [ -x "$PTRACE_NPROOT" ]; then
        out=$(env NPROOT_KEEP_ENV=1 \
                PATH="/data/data/com.termux/files/usr/bin:/system/bin" \
                "$PTRACE_NPROOT" -r "$ROOTFS" /bin/sh -c 'echo $PATH' 2>/dev/null)
        if [ "$out" = "/data/data/com.termux/files/usr/bin:/system/bin" ]; then
                report PASS t13-keep-env "NPROOT_KEEP_ENV=1 keeps the host PATH"
        else
                report FAIL t13-keep-env "got '$out'"
        fi
else
        report SKIP t13-keep-env "build src/nproot first"
fi

# --- t14 NSS: whoami / id served from the guest rootfs ----------------
# The libc-internal opens of /etc/passwd and /etc/group never cross
# the PLT (glibc's nss_files lives inside libc.so since 2.34, musl's
# __getpw_a calls its own fopen), so on a host without those files --
# Android -- whoami printed "unknown uid 0" while `cat /etc/passwd`
# showed the guest copy just fine.  The NSS hooks parse the GUEST
# files; these tests run the real thing under the fake-root identity
# (-0, what pd sh uses and what Android defaults to).
if [ -f "$ROOTFS/etc/passwd" ] && grep -q '^root:' "$ROOTFS/etc/passwd"; then
        out=$(guest_root /usr/bin/whoami 2>/dev/null)
        if [ "$out" = "root" ]; then
                report PASS t14-whoami "whoami prints root (guest /etc/passwd)"
        else
                report FAIL t14-whoami "got '$out'"
        fi
        out=$(guest_root /usr/bin/id 2>/dev/null)
        case "$out" in
        "uid=0(root) gid=0(root)"*)
                report PASS t14-id-names "id resolves user and group names"
                ;;
        *)
                report FAIL t14-id-names "got '$out'"
                ;;
        esac
else
        report SKIP t14-whoami "rootfs has no root passwd entry"
fi

# --- t15 resolver: getaddrinfo served from the guest rootfs ----------
# Same internal-opens problem on the network side: with no host
# /etc/resolv.conf (Android) glibc fell back to 127.0.0.1 and musl
# configured zero nameservers, so apt/apk died with DNS errors while
# nslookup (which parses resolv.conf itself, through the hooked fopen)
# kept working.  The resolver hooks parse the GUEST copies.  Part 1 is
# network-independent: a host entry added to the guest /etc/hosts must
# resolve while the same name in the host's hosts file must not.
if [ -f "$ROOTFS/etc/hosts" ]; then
        t15name="t15-guest-only-host"
        cp "$ROOTFS/etc/hosts" "$ROOTFS/etc/hosts.nproot-t15"
        echo "192.0.2.77 $t15name" >> "$ROOTFS/etc/hosts"
        # Query the family we inserted. `hosts` can try AAAA via DNS first.
        out=$(guest /usr/bin/getent ahostsv4 "$t15name" 2>/dev/null)
        if printf '%s' "$out" | grep -q '192\.0\.2\.77'; then
                report PASS t15-hosts-file "guest /etc/hosts entry resolves"
        else
                report FAIL t15-hosts-file "got '$out'"
        fi
        mv "$ROOTFS/etc/hosts.nproot-t15" "$ROOTFS/etc/hosts"
else
        report SKIP t15-hosts-file "rootfs has no /etc/hosts"
fi

# --- t15b resolver: real DNS through the guest resolv.conf ------------
# Queries the real DNS through the GUEST /etc/resolv.conf (8.8.8.8, the
# proot-distro default) -- the path apk/apt use.  Skips cleanly when
# the environment has no egress (the host cannot resolve either).
if [ -f "$ROOTFS/etc/resolv.conf" ] && \
   grep -q '^nameserver' "$ROOTFS/etc/resolv.conf"; then
        if getent hosts dl-cdn.alpinelinux.org >/dev/null 2>&1; then
                out=$(guest /usr/bin/getent hosts dl-cdn.alpinelinux.org 2>/dev/null)
                if printf '%s' "$out" | grep -Eq '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]*:[0-9a-f]*:'; then
                        report PASS t15-dns "getaddrinfo resolves via guest resolv.conf"
                else
                        report FAIL t15-dns "got '$out'"
                fi
        else
                report SKIP t15-dns "no network egress on this host"
        fi
else
        report SKIP t15-dns "rootfs has no resolv.conf with nameservers"
fi

# --- t15c libc fallback and shim-owned results must both be freeable ---
t15dir=$(mktemp -d "$ROOTFS/tmp/nproot-addrinfo.XXXXXX") || exit 1
: > "$t15dir/empty"
if ${SHEBANG_CC:-cc} -O2 -Wall -Wextra "$SELF_DIR/addrinfo_fallback_test.c" \
        -o "$t15dir/probe"; then
        if out=$(NPROOT_BINDS="$t15dir/empty:/etc/resolv.conf" \
                guest "/tmp/${t15dir##*/}/probe" 2>&1) && \
           [ "$out" = addrinfo-fallback-ok ]; then
                report PASS t15c-addrinfo "libc fallback and shim results freed"
        else
                report FAIL t15c-addrinfo "got '$out'"
        fi
else
        report SKIP t15c-addrinfo "host compiler cannot build the probe"
fi
rm -f "$t15dir/probe" "$t15dir/empty"
rmdir "$t15dir"

# --- t16 package managers: apk update / apt-get update ----------------
# The user-visible symptom this whole resolver work fixes.  apk/apt
# speak getaddrinfo (never their own resolv.conf parsing), so they were
# the canaries.  Network-dependent like t15b; apk's exit status is the
# assertion (its "OK: N distinct packages" line prints on stdout).
# Select the binary before running it so another path cannot hide a crash.
apk_path=
for candidate in /sbin/apk /usr/bin/apk /bin/apk; do
        if [ -x "$ROOTFS$candidate" ]; then
                apk_path=$candidate
                break
        fi
done
if [ -n "$apk_path" ]; then
        if getent hosts dl-cdn.alpinelinux.org >/dev/null 2>&1; then
                out=$(guest "$apk_path" update 2>&1)
                st=$?
                if [ "$st" -eq 0 ] && printf '%s' "$out" | grep -q '^OK:'; then
                        report PASS t16-apk-update "apk update fetches the indexes"
                elif printf '%s' "$out" | grep -qi 'DNS'; then
                        report FAIL t16-apk-update "DNS failure: $out"
                else
                        report FAIL t16-apk-update "apk update rc=$st: $out"
                fi
        else
                report SKIP t16-apk-update "no network egress on this host"
        fi
else
        report SKIP t16-apk-update "rootfs has no apk"
fi
if [ -x "$ROOTFS/usr/bin/apt-get" ]; then
        if getent hosts archive.ubuntu.com >/dev/null 2>&1; then
                # ubuntu-base carries no gpg, so the InRelease signature
                # cannot be verified; --allow-insecure-repositories keeps
                # the download itself the assertion
                out=$(guest /usr/bin/apt-get -o Acquire::AllowInsecureRepositories=true \
                        update 2>&1)
                if printf '%s' "$out" | grep -q '^Fetched'; then
                        report PASS t16-apt-update "apt-get update fetches the indexes"
                elif printf '%s' "$out" | grep -qi 'temporary failure\|DNS'; then
                        report FAIL t16-apt-update "DNS failure in apt"
                else
                        report FAIL t16-apt-update "apt-get update failed: $(printf '%s' "$out" | tail -1)"
                fi
        else
                report SKIP t16-apt-update "no network egress on this host"
        fi
else
        report SKIP t16-apt-update "rootfs has no apt-get"
fi

# --- t17 linkat copy fallback: preserve raw xlate_follow paths ---------
# apk-tools 3.x links an O_TMPFILE index from /proc/self/fd/<fd> into
# its cache.  A managed Android filesystem may reject linkat with EACCES;
# the shim must copy the open inode instead, including its basic mode bits.
# The source path is shared /proc (returned unchanged by xlate_follow), while
# the destination is a relative name (also returned unchanged).  This catches
# accidentally using the translation scratch buffers when xlate_follow
# returned the caller's original pointer.
if ! command -v cc >/dev/null 2>&1; then
        report SKIP t17-linkat-copy "needs cc"
elif ! { ls "$ROOTFS"/lib*/ld-linux-* >/dev/null 2>&1 || \
          ls "$ROOTFS"/usr/lib*/ld-linux-* >/dev/null 2>&1 || \
          ls "$ROOTFS"/lib64/ld-linux-* >/dev/null 2>&1; }; then
        report SKIP t17-linkat-copy "needs a glibc rootfs matching the host"
elif [ ! -d /dev/shm ] || [ ! -w /dev/shm ]; then
        report SKIP t17-linkat-copy "needs a writable /dev/shm tmpfs"
else
        # Keep scratch data on tmpfs, but load the executable from the
        # guest tree. The loader does not translate /dev/shm itself.
        t17dir=$(mktemp -d /dev/shm/nproot-linkat.XXXXXX) || exit 1
        t17bin=$(mktemp "$ROOTFS/tmp/linkat-copy.XXXXXX") || exit 1
        cat > "$t17dir/linkat-copy.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

int main(int argc, char **argv)
{
        static const char payload[] = "index-content";
        const mode_t source_mode = 0755;
        const char *directory = argc > 1 ? argv[1] : "/dev/shm/nproot-linkat-test";
        char procfd[64], got[sizeof(payload)];
        struct stat st;
        struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                         offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_linkat, 0, 1),
                BPF_STMT(BPF_RET | BPF_K,
                         SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {
                .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
                .filter = filter,
        };
        int dirfd, tmpfd, outfd;
        ssize_t n;

        dirfd = open(directory, O_RDONLY | O_DIRECTORY);
        if (dirfd < 0) {
                perror("open bound tmpfs directory");
                return 1;
        }
#ifndef O_TMPFILE
        return 77;
#else
        tmpfd = openat(dirfd, ".", O_TMPFILE | O_RDWR, 0600);
        if (tmpfd < 0) {
                if (errno == EOPNOTSUPP || errno == EINVAL || errno == EISDIR)
                        return 77;
                perror("open O_TMPFILE");
                return 1;
        }
#endif
        if (fchmod(tmpfd, source_mode) != 0) {
                perror("chmod O_TMPFILE source");
                return 1;
        }
        umask(0077);
        if (write(tmpfd, payload, sizeof(payload)) != sizeof(payload)) {
                perror("write O_TMPFILE");
                return 1;
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
                perror("install linkat denial filter");
                return 77;
        }
        snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", tmpfd);
        if (linkat(AT_FDCWD, procfd, dirfd, "index.tmp",
                   AT_SYMLINK_FOLLOW) != 0) {
                perror("linkat copy fallback");
                return 1;
        }
        outfd = openat(dirfd, "index.tmp", O_RDONLY);
        if (outfd < 0) {
                perror("open copied index");
                return 1;
        }
        n = read(outfd, got, sizeof(got));
        if (n != sizeof(payload) || memcmp(got, payload, sizeof(payload))) {
                fprintf(stderr, "copied index contents differ\n");
                return 1;
        }
        if (fstatat(dirfd, "index.tmp", &st, 0) != 0 ||
            (st.st_mode & 0777) != source_mode) {
                fprintf(stderr, "copied index mode differs\n");
                return 1;
        }
        puts("linkat-copy-ok");
        return 0;
}
EOF
        if cc -O2 -Wall -Wextra "$t17dir/linkat-copy.c" \
                -o "$t17bin" 2>/dev/null; then
                out=$("$LITE" -r "$ROOTFS" -- \
                        "/tmp/${t17bin##*/}" "$t17dir" 2>&1)
                st=$?
                case "$st:$out" in
                0:*linkat-copy-ok*)
                        report PASS t17-linkat-copy "EACCES fallback copies O_TMPFILE through returned paths"
                        ;;
                77:*)
                        report SKIP t17-linkat-copy "host filesystem or seccomp cannot run the probe"
                        ;;
                *)
                        report FAIL t17-linkat-copy "rc=$st: $out"
                        ;;
                esac
        else
                report SKIP t17-linkat-copy "host compiler cannot build the probe"
        fi
        rm -f "$t17bin"
        rm -rf "$t17dir"
fi

# --- t18 execvp PATH search semantics ----------------------------------
t18dir=$(mktemp -d "$ROOTFS/tmp/nproot-execvp.XXXXXX") || exit 1
t18guest="/tmp/${t18dir##*/}"
t18bin="$t18dir/execvp-probe"
t18default=$(mktemp "$ROOTFS/bin/nproot-execvp.XXXXXX") || exit 1
t18name=${t18default##*/}
cat > "$t18dir/execvp-probe.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
        if (argc != 4)
                return 90;
        if (strcmp(argv[1], "unset") == 0)
                unsetenv("PATH");
        else if (setenv("PATH", argv[1], 1) != 0)
                return 90;
        if (chdir(argv[2]) != 0)
                return 90;
        char *child[] = { argv[3], NULL };
        execvp(argv[3], child);
        puts(errno == ENOENT ? "ENOENT" : errno == EACCES ? "EACCES" : "other error");
        return 91;
}
EOF
if ${SHEBANG_CC:-cc} -O2 -Wall -Wextra "$t18dir/execvp-probe.c" -o "$t18bin"; then
        t18work="$t18dir"
        mkdir -p "$t18work/tools" "$t18work/first" "$t18work/blocked"
        printf '#!/bin/sh\necho CWD_TOOL\n' > "$t18work/cwdtool"
        printf '#!/bin/sh\necho RELATIVE_TOOL\n' > "$t18work/tools/cwdtool"
        printf '#!/bin/sh\necho DEFAULT_TOOL\n' > "$t18default"
        printf '#!/bin/sh\necho FIRST_TOOL\n' > "$t18work/first/ordertool"
        printf '#!/bin/sh\necho SECOND_TOOL\n' > "$t18work/tools/ordertool"
        printf '#!/bin/sh\necho DENIED_TOOL\n' > "$t18work/blocked/deniedtool"
        printf '#!/bin/sh\necho ALLOWED_TOOL\n' > "$t18work/tools/deniedtool"
        chmod +x "$t18work/cwdtool" "$t18default" \
                "$t18work/first/ordertool" "$t18work/tools/ordertool" \
                "$t18work/tools/cwdtool" "$t18work/tools/deniedtool"
        chmod 644 "$t18work/blocked/deniedtool"
        t18fails=0
        for spec in 'tools|cwdtool|RELATIVE_TOOL' '|cwdtool|CWD_TOOL' \
                'missing::tools|cwdtool|CWD_TOOL' "first|$t18name|ENOENT" \
                "$t18guest/first:tools|ordertool|FIRST_TOOL" \
                'blocked:tools|deniedtool|ALLOWED_TOOL' \
                'blocked:missing|deniedtool|EACCES' \
                "unset|$t18name|DEFAULT_TOOL" 'missing|./cwdtool|CWD_TOOL' \
                "missing|$t18guest/cwdtool|CWD_TOOL"; do
                t18path=${spec%%|*}; t18rest=${spec#*|}
                t18cmd=${t18rest%%|*}; t18want=${t18rest#*|}
                t18status=0
                out=$(guest "$t18guest/execvp-probe" "$t18path" \
                        "$t18guest" "$t18cmd" 2>&1) || t18status=$?
                case "$t18want" in
                        ENOENT|EACCES) t18wantstatus=91 ;;
                        *) t18wantstatus=0 ;;
                esac
                if [ "$out" != "$t18want" ] || [ "$t18status" -ne "$t18wantstatus" ]; then
                        printf 'PATH=%s, %s: expected %s (rc=%s), got %s (rc=%s)\n' \
                                "$t18path" "$t18cmd" "$t18want" "$t18wantstatus" "$out" "$t18status"
                        t18fails=$((t18fails + 1))
                fi
        done
        if [ "$t18fails" -eq 0 ]; then
                report PASS t18-execvp-path "PATH components, defaults, ordering, and slash paths"
        else
                report FAIL t18-execvp-path "$t18fails PATH search cases differed"
        fi
else
        report SKIP t18-execvp-path "host compiler cannot build the probe"
fi
rm -rf "$t18dir"
rm -f "$t18default"

echo "----------------------------------------"
echo "summary: $pass passed, $fail failed, $skipped skipped"
[ "$fail" -eq 0 ]
