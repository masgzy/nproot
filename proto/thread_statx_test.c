/* Build with cc -pthread. Run with LD_PRELOAD=<glibc shim> and
 * NPROOT_ROOT pointing at a directory containing a file named probe. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void *worker(void *arg)
{
        struct statx st;

        if (syscall(SYS_statx, AT_FDCWD, "/probe", 0, STATX_TYPE, &st)) {
                perror("statx");
                return NULL;
        }
        return S_ISREG(st.stx_mode) ? arg : NULL;
}

int main(void)
{
        pthread_t thread;
        int marker;
        void *result = NULL;

        alarm(5);
        if (pthread_create(&thread, NULL, worker, &marker) ||
            pthread_join(thread, &result) || result != &marker) {
                fputs("worker did not complete guest statx\n", stderr);
                return 1;
        }
        return 0;
}
