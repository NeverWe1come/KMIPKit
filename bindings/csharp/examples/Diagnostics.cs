#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Diagnostics
{
    internal static int Run()
    {
        if (Common.Variable("KMIP_LOG_TO_CSHARP") is not null)
        {
            Kmip.EnableLogging(LogLevel.Debug, (level, target, message) =>
                Console.Error.WriteLine($"[{level}] {target}: {message}"));
        }

        try
        {
            ClientOptions opts = Common.Options().WithTrace(ev =>
                Console.Error.WriteLine($"trace {ev.Kind}: {ev.Text}"));

            using var client = Client.Connect(opts);
            var createReq = new CreateRequest()
                .WithObjectType(ObjectType.SymmetricKey)
                .WithAttributes(new Attributes()
                    .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
                    .AddInteger(Tag.CryptographicLength, 256)
                    .AddName("kmipkit-csharp-diagnostics"));

            client.ValidateRequest(createReq);
            Console.WriteLine("preview:\n" + client.PreviewRequest(createReq));

            CreateResponse created = client.Create(createReq);
            Common.Remove(client, created.UniqueIdentifier);

            try
            {
                client.Get(new GetRequest().WithUniqueIdentifier("does-not-exist"));
            }
            catch (KmipServerException srv)
            {
                Console.WriteLine($"server refused ({srv.Kind}): {srv.Message}");
                if (srv.Hint is not null) Console.WriteLine($"hint: {srv.Hint}");
            }
            catch (KmipLibraryException lib)
            {
                Console.WriteLine($"library error ({lib.Kind}): {lib.Message}");
                if (lib.Detail is not null) Console.WriteLine($"detail: {lib.Detail}");
            }
            return 0;
        }
        catch (KmipException ex)
        {
            return Common.Report(ex);
        }
        finally
        {
            Kmip.DisableLogging();
        }
    }
}
