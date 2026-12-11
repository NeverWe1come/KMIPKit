/*
 * The connection itself: the versions of TLS the server accepts, and whether
 * it can be reached at an IPv6 address. The KMIP Profiles require TLS 1.2 or
 * later; the library offers nothing older.
 *
 * The counterpart of verifications/rust/src/checks/connection.rs.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "checks.h"

#define AREA AREA_CONNECTION

static bool connection_query(session *s)
{
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    return query(s, "Query", functions, 1, &answer);
}

static bool tls_1_2(session *s, const void *argument)
{
    (void)argument;
    reach r = {0};
    r.maximum_tls = KMIP_TLS_1_2;
    session_reach(s, r);
    return connection_query(s);
}

static bool tls_1_3(session *s, const void *argument)
{
    (void)argument;
    reach r = {0};
    r.minimum_tls = KMIP_TLS_1_3;
    session_reach(s, r);
    return connection_query(s);
}

static bool ipv6(session *s, const void *argument)
{
    const char *address = argument;
    reach r = {0};
    r.address = address;
    session_reach(s, r);
    note(s, "address: %s", address);
    return connection_query(s);
}

/* --ipv6-host, else --host if it is an IPv6 address or a name with one, in
 * `buffer`; false if there is none. */
static bool ipv6_address(char *buffer, size_t size)
{
    const char *given = option("ipv6-host");
    if (given != NULL) {
        snprintf(buffer, size, "%s", given);
        return true;
    }
    const char *host = option("host");
    if (host == NULL) {
        return false;
    }
    struct in6_addr six;
    struct in_addr four;
    if (inet_pton(AF_INET6, host, &six) == 1) {
        snprintf(buffer, size, "%s", host);
        return true;
    }
    if (inet_pton(AF_INET, host, &four) == 1) {
        return false;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    /* Every address of the name, as when connecting, and the first of IPv6:
     * asking for IPv6 only would make some up (::1 for localhost). */
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *found = NULL;
    if (getaddrinfo(host, NULL, &hints, &found) != 0) {
        return false;
    }
    bool ok = false;
    for (const struct addrinfo *one = found; one != NULL && !ok; one = one->ai_next) {
        if (one->ai_family == AF_INET6) {
            const struct sockaddr_in6 *six_address =
                (const struct sockaddr_in6 *)(const void *)one->ai_addr;
            ok = inet_ntop(AF_INET6, &six_address->sin6_addr, buffer, (socklen_t)size) != NULL;
        }
    }
    freeaddrinfo(found);
    return ok;
}

void checks_connection(session *s)
{
    check(s, AREA, "TLS 1.2", "nothing newer offered",
          "Query (Server Information), offering TLS 1.2 at most", tls_1_2, NULL);
    check(s, AREA, "TLS 1.3", "nothing older accepted",
          "Query (Server Information), accepting TLS 1.3 only", tls_1_3, NULL);
    /* Lasts as long as the check that uses it. */
    static char address[INET6_ADDRSTRLEN + 256];
    if (!ipv6_address(address, sizeof address)) {
        static bool said = false;
        const char *only = option("only");
        if ((only == NULL || strstr("IPv6", only) != NULL) && !said) {
            said = true;
            printf("IPv6: not tried: --host has no IPv6 address, and --ipv6-host gives none\n");
            fflush(stdout);
        }
        return;
    }
    check(s, AREA, "IPv6", "an IPv6 address of the server",
          "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one "
          "--host has)",
          ipv6, address);
}
