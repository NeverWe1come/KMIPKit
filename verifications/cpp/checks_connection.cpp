/*
 * The connection itself: the versions of TLS the server accepts, and whether
 * it can be reached at an IPv6 address. The KMIP Profiles require TLS 1.2 or
 * later; the library offers nothing older. The counterpart of
 * ../c/checks_connection.c.
 */

#include "checks.hpp"

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_CONNECTION;

void query_reaching(Session& s, const struct reach& how) {
    s.reach(how);
    query(s, "Query", {QueryFunction::QueryServerInformation});
}

void tls_1_2(Session& s) {
    struct reach how{};
    how.maximum_tls = static_cast<std::uint32_t>(TlsVersion::Tls1_2);
    query_reaching(s, how);
}

void tls_1_3(Session& s) {
    struct reach how{};
    how.minimum_tls = static_cast<std::uint32_t>(TlsVersion::Tls1_3);
    query_reaching(s, how);
}

void ipv6(Session& s, const char* address) {
    s.note(std::format("address: {}", address));
    struct reach how{};
    how.address = address;
    query_reaching(s, how);
}

} // namespace

} // namespace kmipkit::verify

void checks_connection(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    s.check(
        AREA, "TLS 1.2", "nothing newer offered",
        "Query (Server Information), offering TLS 1.2 at most", tls_1_2);
    s.check(
        AREA, "TLS 1.3", "nothing older accepted",
        "Query (Server Information), accepting TLS 1.3 only", tls_1_3);
    const char* address = ipv6_address();
    if (address == nullptr) {
        return;
    }
    s.check(
        AREA, "IPv6", "an IPv6 address of the server",
        "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host "
        "has)",
        [&](Session& x) { ipv6(x, address); });
}
