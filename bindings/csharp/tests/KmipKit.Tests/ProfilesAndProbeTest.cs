#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class ProfilesAndProbeTest
{
    [Fact]
    public void BuiltInProfilesAndDetectionWork()
    {
        var server = TestServer.Get();
        var all = Profile.All();
        Assert.NotEmpty(all);

        var cosmian = Profile.Find("Cosmian KMS", "5.30.0");
        Assert.Equal("Cosmian KMS", cosmian.Product);
        Assert.Equal("5.30.0", cosmian.Version);
        Assert.Equal("cosmian_kms", cosmian.Name);
        Assert.True(cosmian.BuiltIn);
        Assert.NotEmpty(cosmian.Source);
        Assert.NotEmpty(cosmian.Entries());
        Assert.NotNull(cosmian.Identifies());
        Assert.NotNull(cosmian.Vendor());
        Assert.NotNull(cosmian.Settings());

        Assert.Equal(cosmian, Profile.Find("cosmian_kms", "5.30.0"));

        var bad = Assert.Throws<KmipLibraryException>(() => Profile.Find("NoSuchProduct", "1.0.0"));
        Assert.Equal(ErrorKind.InvalidArgument, bad.Kind);

        using var idClient = Client.Connect(server.IdentityOptions("cosmian|Cosmian KMS|5.30.0"));
        var detected = idClient.DetectProfile();
        Assert.Equal("Cosmian KMS", detected.Product);
        Assert.Equal("5.30.0", detected.Version);
        Assert.Equal(cosmian, detected.Profile);

        var query = idClient.Query(new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
        var identified = Profile.Identify(query);
        Assert.Equal(cosmian, identified.Profile);

        using var newerClient = Client.Connect(server.IdentityOptions("cosmian|Cosmian KMS|5.31.0"));
        var newer = newerClient.DetectProfile();
        Assert.Null(newer.Profile);
        Assert.Equal(cosmian, newer.Nearest);
    }

    [Fact]
    public void EchoServerReflectsWireSettings()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.EchoOptions(Encoding.Json).WithTagNames(TagNames.Hexadecimal));
        var ex = Assert.Throws<KmipServerException>(() => client.Ping(new PingRequest()));
        Assert.Contains("0x420078", ex.ResultMessage ?? ex.Message);
    }

    [Fact]
    public void ProfileLoadingAndValidationWork()
    {
        TestServer.EnsureLibraryLoaded();
        string examplePath = Path.Combine(
            TestServer.RepositoryRoot(),
            "crates", "kmipkit", "tests", "profile-files", "example-kms.yaml");
        Assert.True(File.Exists(examplePath), $"missing {examplePath}");

        string yaml = File.ReadAllText(examplePath);
        Profile.Validate(yaml);

        var bad = Assert.Throws<KmipLibraryException>(() => Profile.Validate("not: [valid: profile"));
        Assert.Equal(ErrorKind.InvalidArgument, bad.Kind);

        var loaded = Profile.FromFile(examplePath, "1.2.0");
        Assert.False(loaded.BuiltIn);
        Assert.Equal("1.2.0", loaded.Version);
        Assert.Equal(loaded, Profile.Find(loaded.Product, "1.2.0"));
    }

    [Fact]
    public void ProbeCommandHelpAndReadOnlyRunWork()
    {
        var server = TestServer.Get();
        Assert.True(Kmip.HasProbe);

        // A probe sends its own requests: no hook may judge them.
        var refused = Assert.Throws<KmipLibraryException>(() => Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("127.0.0.1").WithRequestHook(_ => Verdict.Send()))));
        Assert.Contains("is not for a probe", refused.Message);

        int helpExit = Probe.Command(["--help"]);
        Assert.Equal(0, helpExit);

        var progressCount = 0;
        var result = Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("localhost")
                .WithCaFile(server.FilePath("ca.pem"))
                .WithCertificateFile(server.FilePath("client.pem"))
                .WithKeyFile(server.FilePath("client.key"))
                .WithTimeout(TimeSpan.FromSeconds(10)))
            .WithTlsPort(server.Port)
            .WithHttpsPort(server.HttpsPort)
            .WithTransports(ProbeTransport.TtlvTls)
            .WithProduct("Test Server")
            .WithProductVersion("1.0.0")
            .WithProductVendor("Test")
            .WithReadOnly(true)
            .WithRecord(true)
            .WithProgress((_, _) => Interlocked.Increment(ref progressCount)));

        Assert.False(result.Stopped);
        Assert.True(progressCount > 0);
        Assert.NotNull(result.Report);
        Assert.NotNull(result.Transcript);
        Assert.Empty(result.Objects);

        // Pre-cancelled token stops immediately without leaving objects.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var stopped = Probe.Run(new ProbeOptions()
            .WithConnection(new ClientOptions("localhost")
                .WithCaFile(server.FilePath("ca.pem"))
                .WithCertificateFile(server.FilePath("client.pem"))
                .WithKeyFile(server.FilePath("client.key")))
            .WithTlsPort(server.Port)
            .WithTransports(ProbeTransport.TtlvTls)
            .WithReadOnly(true), cts.Token);
        Assert.True(stopped.Stopped);
        Assert.Equal(ProbeExit.Failed, stopped.Exit);
    }
}
