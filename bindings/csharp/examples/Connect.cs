#nullable enable

using System;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Connect
{
    internal static int Run() => Common.Run(client =>
    {
        Console.WriteLine($"connected: KMIP {client.Version.Label()}");
        // What TLS agreed on: the group is a post-quantum one (X25519MLKEM768) when both ends have OpenSSL 3.5 or
        // something like it. ClientOptions.WithGroups("X25519MLKEM768:x25519") asks for it first.
        if (client.TlsDetails() is { } tls)
        {
            Console.WriteLine($"TLS: {tls.Version}, {tls.CipherSuite ?? "?"}, group {tls.Group ?? "none"}");
        }

        DiscoverVersionsResponse versions = client.DiscoverVersions(new DiscoverVersionsRequest());
        Console.WriteLine("versions: " + string.Join(", ", (versions.ProtocolVersions ?? []).Select(version => version.ProtocolVersionValue())));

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
