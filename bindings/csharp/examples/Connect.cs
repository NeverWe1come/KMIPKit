#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Connect
{
    internal static int Run() => Common.Run(client =>
    {
        Console.WriteLine($"connected: KMIP {client.Version.Label()}");

        DiscoverVersionsResponse versions = client.DiscoverVersions(new DiscoverVersionsRequest());
        Console.WriteLine("versions: " + string.Join(", ", versions.ProtocolVersions ?? []));

        QueryResponse info = client.Query(new QueryRequest().WithQueryFunctions([
            QueryFunction.QueryOperations,
            QueryFunction.QueryObjects,
            QueryFunction.QueryServerInformation,
        ]));
        Console.WriteLine("operations: " + Common.Names(Tag.Operation, info.Operations));
        Console.WriteLine("objects: " + Common.Names(Tag.ObjectType, info.ObjectTypes));
        if (info.VendorIdentification is not null)
        {
            Console.WriteLine("vendor: " + info.VendorIdentification);
        }
    });
}
