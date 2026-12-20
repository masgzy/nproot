#ifndef NPROOT_LINKAT_FALLBACK_H
#define NPROOT_LINKAT_FALLBACK_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

typedef int (*nproot_openat_fn)(int, const char *, int, ...);
typedef int (*nproot_fstatat_fn)(int, const char *, struct stat *, int);
typedef int (*nproot_fchmod_fn)(int, mode_t);
typedef int (*nproot_unlinkat_fn)(int, const char *, int);
typedef void (*nproot_linkat_debug_fn)(const char *, const char *);

/* Shared implementation for nproot_preload.c and its native regression
 * probe. Callbacks let the preload use its RTLD_NEXT functions while the
 * standalone probe uses libc directly. */
static int nproot_linkat_copy_fallback(
        int olddirfd, const char *old, int newdirfd, const char *new, int flags,
        nproot_openat_fn openat_fn, nproot_fstatat_fn fstatat_fn,
        nproot_fchmod_fn fchmod_fn, nproot_unlinkat_fn unlinkat_fn,
        nproot_linkat_debug_fn debug_fn)
{
        char procfd[32];
        const char *src = old;
        int srcfd = -1, dstfd = -1, r = -1, saved_errno = 0;
        char buf[16384];
        struct stat src_st;

        /* linkat(AT_EMPTY_PATH) needs CAP_DAC_READ_SEARCH; the
         * unprivileged equivalent goes through /proc/self/fd. */
        if ((flags & AT_EMPTY_PATH) && old && old[0] == '\0') {
                snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d",
                         olddirfd);
                src = procfd;
        }

        if (debug_fn != NULL)
                debug_fn(src, new);

        srcfd = openat_fn(olddirfd, src, O_RDONLY | O_CLOEXEC |
                          ((flags & AT_SYMLINK_FOLLOW) ? 0 : O_NOFOLLOW));
        if (srcfd < 0)
                goto out;

        /* The source fd usually sits at EOF (apk wrote the whole index
         * into the O_TMPFILE before linking); rewind, but tolerate failure
         * (non-seekable sources cannot be hardlinked either). */
        (void)syscall(SYS_lseek, srcfd, 0, SEEK_SET);

        dstfd = openat_fn(newdirfd, new,
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (dstfd < 0)
                goto out;

        for (;;) {
                long n = syscall(SYS_read, srcfd, buf, sizeof(buf));
                if (n < 0)
                        goto out;
                if (n == 0)
                        break;
                char *p = buf;
                while (n > 0) {
                        long w = syscall(SYS_write, dstfd, p, n);
                        if (w <= 0)
                                goto out;
                        p += w;
                        n -= w;
                }
        }
        if (fstatat_fn(srcfd, "", &src_st, AT_EMPTY_PATH) != 0)
                goto out;

        /* A hard link shares the source inode's basic permissions. The
         * fallback creates a new inode, so undo the destination umask after
         * copying the bytes. Deliberately do not copy ownership or special
         * bits across the emulation boundary. */
        if (fchmod_fn(dstfd, src_st.st_mode & 0777) != 0)
                goto out;

        r = 0;
out:
        if (r != 0)
                saved_errno = errno;
        if (srcfd >= 0)
                syscall(SYS_close, srcfd);
        if (dstfd >= 0) {
                syscall(SYS_close, dstfd);
                if (r != 0)
                        unlinkat_fn(newdirfd, new, 0);
        }
        if (r != 0)
                errno = saved_errno;
        return r;
}

#endif /* NPROOT_LINKAT_FALLBACK_H */
