/* ptrace-trace.c -- minimal syscall tracer for the nproot test stack.
 * The parent forks; the child does PTRACE_TRACEME then execve's the
 * GUEST LOADER with the shim preloaded (the same resumed-stack shape
 * ginstall/census use), so the traced flow is the full translation
 * stack: loader -> shim -> sh -> target.
 * Usage: ptrace-trace <rootfs> <loader> <shim> <command-for-sh>
 * Every syscall exit is logged as "nr <nr> ret <ret>" (x86_64:
 * orig_rax/rax via PTRACE_GETREGS, entry/exit by op flip).
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#if defined(__aarch64__)
#define REG_NR(r)  ((r).regs[8])
#define REG_RET(r) ((r).regs[0])
typedef struct user_pt_regs { unsigned long long regs[31], sp, pc, pstate; } up_regs;
#else
#define REG_NR(r)  ((r).orig_rax)
#define REG_RET(r) ((r).rax)
typedef struct user_regs_struct up_regs;
#endif
#include <sys/wait.h>
#include <sys/uio.h>
#include <unistd.h>

static pid_t slot_pid[512];
static unsigned char slot_enter[512];
static unsigned long slot_nr[512];
static int slot_exit[512];

static int pid_slot(pid_t p)
{
    for (int i = 0; i < 512; i++)
        if (slot_pid[i] == p && !slot_exit[i])
            return i;
    return -1;
}

static int pid_slot_new(pid_t p)
{
    for (int i = 0; i < 512; i++) {
        if (slot_pid[i] == 0 || slot_exit[i]) {
            slot_pid[i] = p;
            slot_enter[i] = 1;
            slot_nr[i] = 0;
            slot_exit[i] = 0;
            return i;
        }
    }
    return -1;
}

int main(int argc, char **argv)
{
    pid_t pid;
    int entering = 1, first = 1;
    unsigned long nr = 0;
    int status;
    char env0[512], env1[512], env2[512], env3[512], env4[512];
    char *child_env[8];
    char *shargv[6];
    char shpath[512];

    if (argc < 5) {
        fprintf(stderr,
                "usage: %s <rootfs> <loader> <shim> <cmd>\n", argv[0]);
        return 2;
    }
    const char *root = argv[1], *loader = argv[2], *shim = argv[3];
    const char *cmd = argv[4];

    snprintf(env0, sizeof(env0), "NPROOT_ROOT=%s", root);
    snprintf(env1, sizeof(env1), "NPROOT_LOADER=%s", loader);
    const char *selfp = getenv("TRACE_SELF");
    snprintf(env2, sizeof(env2), "NPROOT_SELF=%s",
             selfp != NULL ? selfp : "/home/z/my-project/repos/nproot/src/nproot");
    snprintf(env3, sizeof(env3), "LD_PRELOAD=%s", shim);
    snprintf(env4, sizeof(env4), "NPROOT_FAKEID0=1");
    char env5[4096]; char env6[1024];
    snprintf(env5, sizeof(env5), "NPROOT_BINDS=%s", "");
    child_env[5] = env5;
    snprintf(env6, sizeof(env6), "LD_LIBRARY_PATH=%s/lib:%s/usr/lib", root, root);
    child_env[0] = env0; child_env[1] = env1; child_env[2] = env2;
    child_env[3] = env3; child_env[4] = env4; child_env[5] = env5;
    child_env[6] = env6; child_env[7] = NULL;

    snprintf(shpath, sizeof(shpath), "%s/tmp/sh", root);
    shargv[0] = (char *)loader;
    shargv[1] = shpath;
    shargv[2] = (char *)"-c";
    shargv[3] = (char *)cmd;
    shargv[4] = NULL;

    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) {
            perror("PTRACE_TRACEME");
            _exit(3);
        }
        execve(loader, shargv, child_env);
        perror("execve");
        _exit(3);
    }
    ptrace(PTRACE_SETOPTIONS, pid, 0,
           (void *)(long)(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                          PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE |
                          PTRACE_O_TRACEEXEC));
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    for (;;) {
        int sig;
        pid_t who;
        int idx;

        who = waitpid(-1, &status, __WALL);
        if (who < 0)
            break;
        idx = pid_slot(who);
        if (idx < 0) {
            /* unknown child: new fork -- start tracing it */
            idx = pid_slot_new(who);
            ptrace(PTRACE_SETOPTIONS, who, 0,
                   (void *)(long)(PTRACE_O_TRACESYSGOOD |
                                  PTRACE_O_TRACEFORK |
                                  PTRACE_O_TRACEVFORK |
                                  PTRACE_O_TRACECLONE |
                                  PTRACE_O_TRACEEXEC));
            ptrace(PTRACE_SYSCALL, who, 0, 0);
            continue;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            slot_exit[idx] = 1;
            continue;
        }
        if (!WIFSTOPPED(status))
            continue;
        sig = WSTOPSIG(status);
        if (sig == SIGTRAP && (status >> 16) == PTRACE_EVENT_FORK) {
            unsigned long newpid;

            ptrace(PTRACE_GETEVENTMSG, who, 0, &newpid);
            pid_slot_new((pid_t)newpid);
            ptrace(PTRACE_SYSCALL, who, 0, 0);
            continue;
        }
        if (sig == (SIGTRAP | 0x80)) {
            up_regs regs;
            struct iovec iov = { &regs, sizeof(regs) };

            if (ptrace(PTRACE_GETREGSET, who, (void *)1 /*NT_PRSTATUS*/,
                       &iov) == 0) {
                if (slot_enter[idx]) {
                    slot_nr[idx] = REG_NR(regs);
                } else {
                    printf("nr %lu ret 0x%llx\n", slot_nr[idx],
                           (unsigned long long)REG_RET(regs));
                    fflush(stdout);
                }
                slot_enter[idx] = !slot_enter[idx];
            }
            ptrace(PTRACE_SYSCALL, who, 0, 0);
            continue;
        }
        if (sig == SIGTRAP && (status >> 16) != 0) {
            /* event stop (EXEC/EXIT/...): suppress, never deliver */
            ptrace(PTRACE_SYSCALL, who, 0, 0);
            continue;
        }
        ptrace(PTRACE_SYSCALL, who, 0, (void *)(long)sig);
    }
    return 0;
}
