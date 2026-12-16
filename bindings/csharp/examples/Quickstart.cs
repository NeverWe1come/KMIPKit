#nullable enable

using System;
using System.Globalization;
using System.Security.Cryptography;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Quickstart
{
    internal static int Run()
    {
        var opts = new ClientOptions(Environment.GetEnvironmentVariable("KMIP_HOST") ?? "localhost");
        string? port = Environment.GetEnvironmentVariable("KMIP_PORT");
        if (!string.IsNullOrEmpty(port))
        {
            opts.WithPort(int.Parse(port, CultureInfo.InvariantCulture));
        }
        string? ca = Environment.GetEnvironmentVariable("KMIP_CA");
        if (!string.IsNullOrEmpty(ca)) opts.WithCaFile(ca);
        string? cert = Environment.GetEnvironmentVariable("KMIP_CERT");
        string? key = Environment.GetEnvironmentVariable("KMIP_KEY");
        if (!string.IsNullOrEmpty(cert) && !string.IsNullOrEmpty(key))
        {
            opts.WithCertificateFile(cert).WithKeyFile(key);
        }

        try
        {
            using var client = Client.Connect(opts);
            Console.WriteLine($"connected (KMIP {client.Version.Label()})");

            CreateResponse created = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-quickstart")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .Send();
            Id id = created.UniqueIdentifier!;
            Console.WriteLine($"created {id}");

            GetResponse got = client.Get(id).Send();
            byte[] keyBytes = client.KeyBytes(got.Object!);
            Console.WriteLine($"read key ({keyBytes.Length * 8} bits)");
            CryptographicOperations.ZeroMemory(keyBytes);

            client.Destroy(id).Send();
            Console.WriteLine($"destroyed {id}");
            return 0;
        }
        catch (KmipException ex)
        {
            Console.Error.WriteLine($"error ({ex.Kind}): {ex.Message}");
            if (ex.Hint is not null) Console.Error.WriteLine($"hint: {ex.Hint}");
            return 1;
        }
    }
}
