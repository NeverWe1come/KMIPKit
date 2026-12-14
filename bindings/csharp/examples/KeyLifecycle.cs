#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class KeyLifecycle
{
    internal static int Run() => Common.Run(client =>
    {
        string name = "kmipkit-csharp-lifecycle";
        Id? first = null;
        Id? rotated = null;
        try
        {
            first = client.CreateAesKey(256)
                .WithName(name)
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .Send().UniqueIdentifier;
            Console.WriteLine($"created {first}");

            LocateResponse found = client.Locate().WithName(name).Send();
            Console.WriteLine($"located {found.UniqueIdentifiers?.Count ?? 0} object(s)");

            client.Activate(first!).Send();
            Console.WriteLine($"activated {first}");

            rotated = client.ReKey(first!).WithName(name + "-v2").Send().UniqueIdentifier;
            Console.WriteLine($"rotated to {rotated}");
        }
        finally
        {
            Common.Remove(client, rotated);
            Common.Remove(client, first);
        }
    });
}
