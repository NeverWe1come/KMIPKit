/*
 * The connection itself: the versions of TLS the server accepts, and whether
 * it can be reached at an IPv6 address. The KMIP Profiles require TLS 1.2 or
 * later; the library offers nothing older.
 *
 * The counterpart of verifications/rust/src/checks/connection.rs.
 */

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

void checks_connection(session *s)
{
    check(s, AREA, "TLS 1.2", "nothing newer offered",
          "Query (Server Information), offering TLS 1.2 at most", tls_1_2, NULL);
    check(s, AREA, "TLS 1.3", "nothing older accepted",
          "Query (Server Information), accepting TLS 1.3 only", tls_1_3, NULL);
    const char *address = ipv6_address();
    if (address == NULL) {
        return;
    }
    check(s, AREA, "IPv6", "an IPv6 address of the server",
          "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one "
          "--host has)",
          ipv6, address);
}
