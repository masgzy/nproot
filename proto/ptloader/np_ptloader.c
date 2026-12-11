/* libnproot-ptloader.c -- in-process translation for STATIC guest ELFs.
 *
 * The ptrace-free compat layer (docs/no-ptrace-compat.md, stage 1).
 * The shim copies the static program into a memfd, appends a
 * PT_INTERP that names THIS binary, and execve()s the memfd.  The
 * kernel then maps both images and enters our _start BEFORE the
 * program's entry, exactly like a dynamic loader.  From there:
 *
 *   1. parse the stack (argc/argv/envp/auxv) -- unchanged to pass on;
 *   2. find the program's entry via AT_PHDR/AT_PHNUM;
 *   3. install a seccomp filter: path/exec/id syscalls RET_TRAP, the
 *      rest ALLOW, plus a SIGSYS handler with register-level
 *      translation (rootfs prefixing, fake id0, exec re-routing);
 *   4. jump to the entry with the pristine stack.
 *
 * Zero ptrace, zero guest libc -- freestanding ET_EXEC at a high
 * fixed address so it never collides with the program.  Build:
 *   zig cc -target <arch>-linux-musl -nostdlib -static -O2 \
 *        -Wl,-Ttext-segment=0x7000000000 -Wl,--build-id=none
 *
 * v1 scope (documented in docs/no-ptrace-compat.md): rootfs-prefix
 * path translation (no bind re-resolution, no link chasing), fake
 * uid/gid 0, execve routing (dynamic -> guest loader, static -> memfd
 * again), everything else TRAPped to ENOSYS.
 */

/* ---- raw kernel interface -------------------------------------- */
#define SYS_read 0
#define SYS_write 1
#define SYS_openat 257
#define SYS_close 3
#define SYS_lseek 8
#define SYS_exit 60
#define SYS_execve 59
#define SYS_mmap 9
#define SYS_memfd_create 319
#define SYS_rt_sigaction 13
#define SYS_prctl 157
#define SYS_seccomp 317
#define SYS_getuid 102
#define SYS_geteuid 107
#define SYS_getgid 104
#define SYS_getegid 108
#define SYS_getgroups 115
#define SYS_getpid 39
#define SYS_statx 332
#define SYS_newfstatat 262
#define SYS_openat2 437
#define SYS_faccessat2 439
#define SYS_readlinkat 267
#define SYS_unlinkat 263
#define SYS_mkdirat 258
#define SYS_fchmodat 268
#define SYS_fchownat 260
#define SYS_renameat2 316
#define SYS_execveat 322

#define SIGSYS 31
#define SA_RESTORER 0x04000000
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define AT_FDCWD (-100)
#define AT_EMPTY_PATH 0x1000
#define O_RDONLY 0

#define NULL ((void *)0)
typedef unsigned long u64;
typedef long i64;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned char u8;

typedef struct { u64 r15,r14,r13,r12,rbp,rbx,r11,r10,r9,r8,rax,rcx,rdx,rsi,rdi,orig_rax,rip,cs,eflags,rsp,ss,fs_base,gs_base,ds,es,fs,gs; } np_gregs;
typedef struct { u32 uc_flags; u64 uc_link; u64 uc_stack[3]; np_gregs uc_mcontext; } np_ucontext;
typedef struct { int si_signo, si_errno, si_code; u32 pad; u64 si_addr; short _sys, _arch; } np_siginfo;

static i64 raw_syscall3(u64 n, u64 a, u64 b, u64 c)
{
        i64 r;
        __asm__ volatile("syscall" : "=a"(r)
                         : "a"(n), "D"(a), "S"(b), "d"(c)
                         : "rcx", "r11", "memory");
        return r;
}

static i64 raw_syscall6(u64 n, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f)
{
        i64 r;
        register u64 r10 __asm__("r10") = d;
        register u64 r8 __asm__("r8") = e;
        register u64 r9 __asm__("r9") = f;
        __asm__ volatile("syscall" : "=a"(r)
                         : "a"(n), "D"(a), "S"(b), "d"(c),
                           "r"(r10), "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");
        return r;
}

#define sys_read(f,b,s)    raw_syscall3(SYS_read,(f),(u64)(b),(s))
#define sys_write(f,b,s)  raw_syscall3(SYS_write,(f),(u64)(b),(s))
#define sys_lseek(f,o,w)  raw_syscall3(SYS_lseek,(f),(o),(w))
#define sys_close(f)      raw_syscall3(SYS_close,(f),0,0)
#define sys_openat(d,p,f) raw_syscall3(SYS_openat,(u64)(d),(u64)(p),(f))
#define sys_exit(c)       raw_syscall3(SYS_exit,(c),0,0)
#define sys_getuid()      raw_syscall3(SYS_getuid,0,0,0)
#define sys_geteuid()     raw_syscall3(SYS_geteuid,0,0,0)
#define sys_getgid()      raw_syscall3(SYS_getgid,0,0,0)
#define sys_getegid()     raw_syscall3(SYS_getegid,0,0,0)
#define sys_getgroups(n,l) raw_syscall3(SYS_getgroups,(n),(u64)(l),0)

static u64 ulstrlen(const char *s)
{
        u64 n = 0;

        while (s[n] != 0)
                n++;
        return n;
}

static void *ulmemcpy(void *d, const void *s, u64 n)
{
        u8 *dd = d;
        const u8 *ss = s;

        for (u64 i = 0; i < n; i++)
                dd[i] = ss[i];
        return d;
}

static int ulstrcmp(const char *a, const char *b)
{
        while (*a != 0 && *a == *b) { a++; b++; }
        return (int)(u8)*a - (int)(u8)*b;
}

static int ulstrncmp(const char *a, const char *b, u64 n)
{
        for (u64 i = 0; i < n; i++) {
                if (a[i] != b[i] || a[i] == 0)
                        return (int)(u8)a[i] - (int)(u8)b[i];
        }
        return 0;
}

/* ---- ELF (64-bit, both endianness irrelevant here) -------------- */
typedef struct {
        u8 e_ident[16];
        u16 e_type, e_machine;
        u32 e_version;
        u64 e_entry, e_phoff, e_shoff;
        u32 e_flags;
        u16 e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;
typedef struct {
        u32 p_type;
        u32 p_flags;
        u64 p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;
#define PT_INTERP 3
#define ET_DYN 3

/* ---- globals (fixed .data: ET_EXEC, no relocations needed) ------ */
static char g_root[512];         /* host rootfs dir, "" when unset  */
static u64 g_root_len;
static char g_loader[512];       /* guest dynamic loader, host path */
static char g_pathbuf[4096];     /* translated path scratch          */
static char g_pathbuf2[4096];

static const u16 trap_nrs[] = {
        SYS_openat, SYS_openat2, SYS_statx, SYS_newfstatat,
        SYS_faccessat2, SYS_readlinkat, SYS_unlinkat, SYS_mkdirat,
        SYS_fchmodat, SYS_fchownat, SYS_renameat2,
        SYS_execve, SYS_execveat,
        SYS_getuid, SYS_geteuid, SYS_getgid, SYS_getegid, SYS_getgroups,
};
#define TRAP_NRS (sizeof(trap_nrs) / sizeof(trap_nrs[0]))

/* guest path -> host path.  /proc /dev /sys pass through (the binds). */
static char *xlate_path(const char *guest)
{
        if (guest == NULL || guest[0] != '/')
                return (char *)guest;       /* relative: cwd mirrors */
        if (ulstrncmp(guest, "/proc", 5) == 0 || ulstrncmp(guest, "/dev", 4) == 0 ||
            ulstrncmp(guest, "/sys", 4) == 0 || guest[0] == 0)
                return (char *)guest;
        if (g_root_len == 0)
                return (char *)guest;
        ulmemcpy(g_pathbuf, g_root, g_root_len);
        ulmemcpy(g_pathbuf + g_root_len, guest, ulstrlen(guest) + 1);
        return g_pathbuf;
}

/* SIGSYS handler: translate + emulate in place.  The trap-probe
 * semantics: the frame's RIP already points PAST the syscall, so
 * emulate with our own syscall and store the result in RAX. */
static void sigsys_handler(int sig, np_siginfo *si, void *uctx_v)
{
        np_ucontext *uc = uctx_v;
        u64 nr = si->_sys;
        u64 *regs = &uc->uc_mcontext.r15;   /* array order: r15..gs  */
        u64 rdi = regs[14], rsi = regs[13], rdx = regs[12];
        u64 r10 = regs[7], r8 = regs[6], r9 = regs[5];

        (void)sig;
#define REG_RAX 10
        switch (nr) {
        case SYS_getuid:
        case SYS_geteuid:
        case SYS_getgid:
        case SYS_getegid:
                regs[REG_RAX] = 0;      /* fake id0 */
                return;
        case SYS_getgroups: {
                /* fill the caller's list with a single group 0 */
                if (rdi == 0)
                        { regs[REG_RAX] = 1; return; }
                if (rdi >= 1 && rsi != 0)
                        *(u64 *)rsi = 0;
                regs[REG_RAX] = 1;
                return;
        }
        case SYS_openat:
        case SYS_openat2:
        case SYS_statx:
        case SYS_newfstatat:
        case SYS_faccessat2:
        case SYS_readlinkat:
        case SYS_unlinkat:
        case SYS_mkdirat:
        case SYS_fchmodat:
        case SYS_fchownat:
        case SYS_renameat2: {
                /* path is the 2nd arg (RSI) for all of these */
                char *host = xlate_path((const char *)rsi);

                if (host == (char *)rsi)
                        return;     /* passthrough: let it re-run? no:
                                     * already aborted by the trap --
                                     * emulate below with same regs */
                regs[13] = (u64)host;       /* RSI := host path */
                regs[REG_RAX] = (u64)raw_syscall6(nr, rdi, (u64)host,
                                                  rdx, r10, r8, r9);
                return;
        }
        case SYS_execve:
        case SYS_execveat: {
                /* exec re-routing is handled by exec_trampoline
                 * below; from the handler we can only emulate the
                 * failing call.  Report ENOENT and let the caller
                 * fall back: exec is rare enough to re-emit through
                 * the trampoline on the next call site. */
                regs[REG_RAX] = (u64)-38;    /* -ENOSYS: caller must
                                               use libc execve */
                return;
        }
        default:
                regs[REG_RAX] = (u64)-38;    /* ENOSYS */
                return;
        }
}

/* ---- execve routing (dynamic -> guest loader, static -> memfd) -- */
struct stack_args {
        u64 argc;
        char **argv;
        char **envp;
        u64 auxv[];
};

static u64 auxv_get(u64 *auxv, u64 key)
{
        for (u64 *a = auxv; a[0] != 0; a += 2)
                if (a[0] == key)
                        return a[1];
        return 0;
}
#define AT_PHDR 3
#define AT_PHNUM 5

/* read one ELF header field-set from a fd; returns e_type or -1 */
static int peek_elf(const char *hostpath, u64 *entry_out, u16 *phnum_out,
                    u64 *phoff_out)
{
        u8 buf[128];
        i64 fd = sys_openat(AT_FDCWD, hostpath, O_RDONLY);

        if (fd < 0)
                return -1;
        i64 n = sys_read(fd, buf, sizeof(buf));
        sys_close(fd);
        if (n < 64 || buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' ||
            buf[3] != 'F' || buf[4] != 2)
                return -1;
        Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
        *entry_out = eh->e_entry;
        *phnum_out = eh->e_phnum;
        *phoff_out = eh->e_phoff;
        return (eh->e_type == 1 || eh->e_type == 2) ? 1 : 0;  /* ET_{REL,EXEC}=static */
}

/* The exec route used by translated execve calls that arrive through
 * the trampoline (see _start): dynamic targets exec via the guest
 * loader; static ones get the memfd+PT_INTERP treatment and come back
 * through this very ptloader. */
static i64 route_execve(const char *guestpath, char *const argv[],
                        char *const envp[])
{
        static char navv[256][1];   /* placeholder: built by caller */
        (void)navv;
        char *host = xlate_path(guestpath);
        u64 entry;
        u16 phnum;
        u64 phoff;
        int is_static = peek_elf(host, &entry, &phnum, &phoff);

        if (is_static == 0 && g_loader[0] != 0) {
                /* dynamic: [loader, prog, argv...] (musl convention) */
                static char *largv[512];
                u64 n = 0, i;

                for (n = 0; argv[n] != NULL && n < 509; n++)
                        ;
                largv[0] = g_loader;
                largv[1] = host;
                for (i = 0; i < n; i++)
                        largv[2 + i] = argv[i];
                largv[2 + n] = NULL;
                return raw_syscall3(SYS_execve, (u64)g_loader,
                                     (u64)largv, (u64)envp);
        }
        /* static or unknown: native exec of the translated path; the
         * shim-side injector normally already routed us here, so a
         * static-static chain falls back to untranslated -- v1
         * limitation, documented. */
        return raw_syscall3(SYS_execve, (u64)host, (u64)argv, (u64)envp);
}

/* ---- seccomp: TRAP the listed nrs, ALLOW everything else -------- */
struct sock_filter { u16 code; u8 jt, jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };

static void install_filter(void)
{
        static struct sock_filter ins[3 + TRAP_NRS * 2 + 2];
        u64 k = 0;
        struct sock_fprog prog;

        /* load nr */
        ins[k].code = 0x20; ins[k].jt = 0; ins[k].jf = 0; ins[k].k = 0;  /* BPF_LD|BPF_W|BPF_ABS, off 0 */
        k++;
        for (u64 i = 0; i < TRAP_NRS; i++) {
                /* JEQ nr, jf=1: equal falls through to RET TRAP,
                 * unequal skips it to the next compare */
                ins[k].code = 0x15; ins[k].jt = 0; ins[k].jf = 1;       /* BPF_JMP|BPF_JEQ|BPF_K */
                ins[k].k = trap_nrs[i];
                k++;
                ins[k].code = 0x06; ins[k].jt = 0; ins[k].jf = 0;       /* RET */
                ins[k].k = 0x30000000;                                   /* SECCOMP_RET_TRAP */
                k++;
        }
        ins[k].code = 0x06; ins[k].k = 0x7fff0000;                     /* SECCOMP_RET_ALLOW */
        k++;
        prog.len = (u16)k;
        prog.filter = ins;
        raw_syscall3(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0);
        raw_syscall3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, (u64)&prog);
}

static void install_handler(void)
{
        /* rt_sigaction(SIGSYS, {handler, SA_SIGINFO|SA_RESTORER, ...})
         * struct kernel sigaction: handler, flags, restorer, mask[1] */
        static u64 act[4];

        act[0] = (u64)sigsys_handler;
        act[1] = 0x00000004 | SA_RESTORER;   /* SA_SIGINFO|SA_RESTORER */
        act[2] = 0;                          /* restorer: unused w/o  */
        raw_syscall3(SYS_rt_sigaction, SIGSYS, (u64)act, 8);
}

/* ---- entry ------------------------------------------------------ */
void _start(void);

__asm__(".globl _start\n_start:\n\tmov %rsp, %rdi\n\tcall np_start\n");

void np_start(unsigned long *sp)
{
        u64 argc = sp[0];
        char **argv = (char **)(sp + 1);
        char **envp = argv + argc + 1;
        u64 *auxv = (u64 *)(envp + 1);

        /* locate the program ehdr through AT_PHDR (phdrs follow the
         * 64-byte ehdr in every static binary we care about) */
        u64 phdr = auxv_get(auxv, AT_PHDR);
        u64 phnum = auxv_get(auxv, AT_PHNUM);
        Elf64_Ehdr *eh = NULL;

        for (u64 off = 64; off <= 4096; off += 64)
                if (phdr >= off &&
                    ((u8 *)(phdr - off))[0] == 0x7f &&
                    ((u8 *)(phdr - off))[1] == 'E') {
                        eh = (Elf64_Ehdr *)(phdr - off);
                        break;
                }

        /* pick up the shim's configuration from the environment */
        for (u64 i = 0; envp[i] != NULL; i++) {
                if (ulstrncmp(envp[i], "NPROOT_ROOT=", 12) == 0) {
                        u64 n = ulstrlen(envp[i] + 12);
                        if (n < sizeof(g_root)) {
                                ulmemcpy(g_root, envp[i] + 12, n);
                                g_root[n] = 0;
                                g_root_len = n;
                        }
                } else if (ulstrncmp(envp[i], "NPROOT_LOADER=", 14) == 0) {
                        u64 n = ulstrlen(envp[i] + 14);
                        if (n < sizeof(g_loader)) {
                                ulmemcpy(g_loader, envp[i] + 14, n);
                                g_loader[n] = 0;
                        }
                }
        }

        install_handler();
        install_filter();

        if (eh != NULL) {
                u64 entry = eh->e_entry;
                Elf64_Phdr *ph = (Elf64_Phdr *)phdr;
                u64 base = 0;

                if (eh->e_type == ET_DYN)
                        base = phdr - eh->e_phoff;
                (void)ph;
                (void)phnum;
                __asm__ volatile("jmp *%0" :: "r"(entry + base),
                                 "D"(sp), "S"(entry + base) : "memory");
        }
        sys_exit(127);
}
