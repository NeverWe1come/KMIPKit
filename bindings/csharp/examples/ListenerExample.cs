#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class ListenerExample
{
    internal static int Run()
    {
        string address = Common.Variable("KMIP_LISTEN") ?? "127.0.0.1:5696";
        string? cert = Common.Variable("KMIP_CERT");
        string? key = Common.Variable("KMIP_KEY");
        string? ca = Common.Variable("KMIP_CA");
        if (cert is null || key is null || ca is null)
        {
            Console.Error.WriteLine("Set KMIP_CERT, KMIP_KEY, and KMIP_CA.");
            return 2;
        }

        var handler = new Handler()
            .OnMessage(v => Console.WriteLine($"message in KMIP {v.Label()}"))
            .OnPut(put => Console.WriteLine($"Put {put.UniqueIdentifier}"))
            .OnNotify(notify => Console.WriteLine($"Notify {notify.UniqueIdentifier}"))
            .OnQuery((_, _, answer) => answer.WithVendorIdentification("KmipKit C# Listener"));

        try
        {
            using var listener = Listener.Bind(new ListenerOptions(address)
                .WithCertificateFile(cert)
                .WithKeyFile(key)
                .WithCaFile(ca));
            Console.WriteLine($"listening on {address} (port {listener.Port})");
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                listener.Dispose();
            };

            while (true)
            {
                Connection conn;
                try
                {
                    conn = listener.Accept();
                }
                catch (KmipLibraryException ex) when (ex.Kind == ErrorKind.Timeout)
                {
                    continue;
                }
                catch (KmipLibraryException ex) when (ex.Kind == ErrorKind.ListenerClosed)
                {
                    break;
                }
                using (conn)
                {
                    Console.WriteLine($"peer connected: {conn.Peer}");
                    ServeEnd end = conn.Serve(handler);
                    Console.WriteLine($"peer ended: {end}");
                }
            }
            return 0;
        }
        catch (KmipException ex)
        {
            return Common.Report(ex);
        }
    }
}
