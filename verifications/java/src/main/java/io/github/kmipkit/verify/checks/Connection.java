package io.github.kmipkit.verify.checks;

import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.TlsVersion;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Reach;
import io.github.kmipkit.verify.Session;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

/**
 * The connection itself: the versions of TLS the server accepts, and whether
 * it can be reached at an IPv6 address. The KMIP Profiles require TLS 1.2 or
 * later; the library offers nothing older.
 *
 * <p>The counterpart of verifications/c/checks_connection.c and
 * verifications/rust/src/checks/connection.rs.
 */
public final class Connection {
    private static final Area AREA = Area.CONNECTION;
    /** Whether the line that the IPv6 check is not tried was printed. */
    private static boolean said;

    private Connection() {}

    public static void run(Session s) {
        s.check(AREA, "TLS 1.2", "nothing newer offered", "Query (Server Information), offering TLS 1.2 at most",
            c -> {
                c.reach(new Reach(null, TlsVersion.TLS_1_2, null, false));
                query(c);
            });
        s.check(AREA, "TLS 1.3", "nothing older accepted", "Query (Server Information), accepting TLS 1.3 only",
            c -> {
                c.reach(new Reach(TlsVersion.TLS_1_3, null, null, false));
                query(c);
            });
        String address = ipv6Address();
        if (address == null) {
            String only = Options.option("only");
            if ((only == null || "IPv6".contains(only)) && !said) {
                said = true;
                System.out.println("IPv6: not tried: --host has no IPv6 address, and --ipv6-host gives none");
            }
            return;
        }
        s.check(AREA, "IPv6", "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)", c -> {
                c.reach(new Reach(null, null, address, false));
                c.note("address: " + address);
                query(c);
            });
    }

    private static void query(Session s) throws Fail {
        s.go("Query", new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
    }

    /** --ipv6-host, else --host if it is an IPv6 address or a name with one; null if none. */
    static String ipv6Address() {
        String address = Options.option("ipv6-host");
        if (address != null) {
            return address;
        }
        String host = Options.option("host");
        if (host == null) {
            return null;
        }
        if (host.contains(":")) {
            return host;
        }
        if (host.matches("[0-9.]+")) {
            return null;
        }
        try {
            for (InetAddress one : InetAddress.getAllByName(host)) {
                if (one instanceof Inet6Address) {
                    return one.getHostAddress();
                }
            }
        } catch (UnknownHostException e) {
            return null;
        }
        return null;
    }
}
