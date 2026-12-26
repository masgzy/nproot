/* Exercise both result layouts without making any DNS requests. */
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>

int main(void)
{
        struct addrinfo hints = { .ai_family = AF_INET, .ai_flags = AI_CANONNAME };
        const char *names[] = { "127.1", "127.0.0.1" };

        /* The abbreviated form is accepted by libc but not inet_pton.
         * With no guest nameserver it goes through the libc fallback. */
        for (int i = 0; i < 32; i++) {
                struct addrinfo *list = NULL;
                int rc = getaddrinfo(names[i % 2], "443", &hints, &list);

                if (rc != 0 || !list || !list->ai_canonname) {
                        fprintf(stderr, "getaddrinfo(%s): rc=%d\n", names[i % 2], rc);
                        return 1;
                }
                for (struct addrinfo *p = list; p; p = p->ai_next) {
                        struct sockaddr_in *sa = (struct sockaddr_in *)p->ai_addr;

                        if (p->ai_family != AF_INET || !sa ||
                            p->ai_addrlen < sizeof(*sa) ||
                            sa->sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
                            sa->sin_port != htons(443))
                                return 2;
                }
                freeaddrinfo(list);
        }
        puts("addrinfo-fallback-ok");
        return 0;
}
