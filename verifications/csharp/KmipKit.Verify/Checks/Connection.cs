#nullable enable

using System;
using System.Net;
using System.Net.Sockets;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify.Checks;

/// <summary>
/// The connection itself: the versions of TLS the server accepts, and whether
/// it can be reached at an IPv6 address.
/// </summary>
public static class Connection
{
    private const Area TableArea = Area.Connection;
    private static bool _said;

    public static void Run(Session s)
    {
        s.Check(TableArea, "TLS 1.2", "nothing newer offered", "Query (Server Information), offering TLS 1.2 at most",
            c =>
            {
                c.SetReach(new Reach(null, TlsVersion.Tls1_2, null, false));
                Query(c);
            });
        s.Check(TableArea, "TLS 1.3", "nothing older accepted", "Query (Server Information), accepting TLS 1.3 only",
            c =>
            {
                c.SetReach(new Reach(TlsVersion.Tls1_3, null, null, false));
                Query(c);
            });
        string? address = Ipv6Address();
        if (address is null)
        {
            string? only = Options.Option("only");
            if ((only is null || "IPv6".Contains(only, StringComparison.Ordinal)) && !_said)
            {
                _said = true;
                Console.WriteLine("IPv6: not tried: --host has no IPv6 address, and --ipv6-host gives none");
            }
            return;
        }
        s.Check(TableArea, "IPv6", "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)", c =>
            {
                c.SetReach(new Reach(null, null, address, false));
                c.Note("address: " + address);
                Query(c);
            });
    }

    private static void Query(Session s) =>
        s.Go("Query", new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));

    internal static string? Ipv6Address()
    {
        string? address = Options.Option("ipv6-host");
        if (address is not null)
        {
            return address;
        }
        string? host = Options.Option("host");
        if (host is null)
        {
            return null;
        }
        if (host.Contains(':'))
        {
            return host;
        }
        bool digitsAndDots = host.Length > 0;
        foreach (char c in host)
        {
            if ((c < '0' || c > '9') && c != '.')
            {
                digitsAndDots = false;
                break;
            }
        }
        if (digitsAndDots)
        {
            return null;
        }
        try
        {
            foreach (IPAddress one in Dns.GetHostAddresses(host))
            {
                if (one.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    return one.ToString();
                }
            }
        }
        catch (SocketException)
        {
            return null;
        }
        return null;
    }
}
