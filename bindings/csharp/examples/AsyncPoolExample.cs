#nullable enable

using System;
using System.Linq;
using System.Threading.Tasks;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class AsyncPoolExample
{
    internal static async Task<int> RunAsync()
    {
        try
        {
            await using var pool = await AsyncPool.OpenAsync(Common.Options(), 4);
            Console.WriteLine($"async pool ready: KMIP {pool.Version.Label()}");

            Task<CreateResponse>[] creating = Enumerable.Range(0, 12)
                .Select(i => pool.CreateAesKey(256).WithName($"kmipkit-csharp-async-{i}").Send())
                .ToArray();
            CreateResponse[] created = await Task.WhenAll(creating);
            Console.WriteLine($"created {created.Length} keys concurrently");

            Item reason = Structures.RevocationReason(RevocationReasonCode.CessationOfOperation);
            await Task.WhenAll(created.Select(c => pool.Retire(c.UniqueIdentifier!, reason).Send()));
            Console.WriteLine("retired all keys");
            return 0;
        }
        catch (KmipException ex)
        {
            return Common.Report(ex);
        }
    }
}
