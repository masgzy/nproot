#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/types.h>
int main(void)
{
    int (*rchown)(const char *, uid_t, gid_t) = dlsym(RTLD_NEXT, "chown");
    if (rchown == NULL) { printf("dlsym failed\n"); return 1; }
    errno = 0;
    int rc = rchown("/home/z/my-project/test-env/ubuntu/var/lib/apt/lists/partial", 100, 0);
    printf("dlsym chown = %p, rc=%d errno=%d (%s)\n", (void*)rchown, rc, errno, strerror(errno));
    return 0;
}
