#nullable enable

using System;
using System.Threading;
using KmipKit;

namespace KmipKit.Examples;

internal static class ProbeExample
{
    internal static int Run()
    {
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        try
        {
            ClientOptions conn = Common.StandardOptions();
            var probeOpts = new ProbeOptions()
                .WithConnection(conn)
                .WithTlsPort(conn.Port)
                .WithReadOnly(Common.Variable("KMIP_PROBE_READ_ONLY") is not null)
                .WithProgress((n, what) => Console.Error.WriteLine($"[{n}] {what}"));

            string? httpsPort = Common.Variable("KMIP_HTTPS_PORT");
            if (httpsPort is not null) probeOpts.WithHttpsPort(Common.ParsePort(httpsPort));
            string? vendor = Common.Variable("KMIP_PROBE_VENDOR");
            if (vendor is not null) probeOpts.WithVendor(vendor);

            ProbeResult result = Probe.Run(probeOpts, cts.Token);
            Console.WriteLine($"exit: {result.Exit}, stopped: {result.Stopped}, findings: {result.Findings.Count}");
            if (result.Profile is not null)
            {
                Console.WriteLine(result.Profile);
            }
            return (int)result.Exit;
        }
        catch (KmipException ex)
        {
            return Common.Report(ex);
        }
    }
}
