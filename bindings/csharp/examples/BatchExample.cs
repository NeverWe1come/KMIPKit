#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class BatchExample
{
    internal static int Run() => Common.Run(client =>
    {
        Id? keyId = null;
        try
        {
            using var batch = client.Batch().WithOnError(BatchErrorContinuationOption.Continue);
            Receipt<CreateResponse> rCreate = batch.Add(
                client.CreateAesKey(256).WithName("kmipkit-csharp-batch").Request);
            Receipt<ActivateResponse> rActivate = batch.Add(
                new ActivateRequest().WithUniqueIdentifier(Id.Placeholder()));
            Receipt<GetResponse> rMissing = batch.Add(
                new GetRequest().WithUniqueIdentifier("no-such-object"));

            BatchResults results = batch.Send();
            keyId = results.Get(rCreate).UniqueIdentifier;
            Console.WriteLine($"batch created {keyId}");
            Console.WriteLine($"batch activated {results.Get(rActivate).UniqueIdentifier}");
            Console.WriteLine($"missing succeeded: {results.Succeeded(rMissing)}");
        }
        finally
        {
            Common.Remove(client, keyId);
        }
    });
}
