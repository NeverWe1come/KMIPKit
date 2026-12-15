#nullable enable

using System;
using System.Linq;
using System.Threading.Tasks;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class PoolExample
{
    internal static int Run()
    {
        try
        {
            ClientOptions opts = Common.Options()
                .WithRetry(Retry.Of(3, TimeSpan.FromMilliseconds(200)))
                .WithPoolWait(TimeSpan.FromSeconds(10));

            using var pool = Pool.Open(opts, 4);
            var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
            {
                using var client = pool.Get();
                CreateResponse created = client.CreateAesKey(128).WithName($"kmipkit-csharp-pool-{i}").Send();
                Console.WriteLine($"worker {i} created {created.UniqueIdentifier}");
                Common.Remove(client, created.UniqueIdentifier);
            })).ToArray();
            Task.WaitAll(tasks);
            return 0;
        }
        catch (AggregateException agg) when (agg.InnerException is KmipException ke)
        {
            return Common.Report(ke);
        }
        catch (KmipException ex)
        {
            return Common.Report(ex);
        }
    }
}
