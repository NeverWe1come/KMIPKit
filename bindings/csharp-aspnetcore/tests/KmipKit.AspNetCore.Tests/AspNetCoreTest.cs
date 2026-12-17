#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Xml.Linq;
using KmipKit.Spec;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace KmipKit.AspNetCore.Tests;

public sealed class AspNetCoreTest
{
    /// <summary>A host of the settings of the test server, changed by <paramref name="changes"/>.</summary>
    private static IHost Host(
        Dictionary<string, string?>? changes = null, Action<IServiceCollection>? services = null, string? ring = null)
    {
        Dictionary<string, string?> settings = TestServer.Get().Settings();
        foreach (KeyValuePair<string, string?> change in changes ?? new())
        {
            settings[change.Key] = change.Value;
        }
        HostApplicationBuilder builder = Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(settings);
        services?.Invoke(builder.Services);
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
        builder.Services.AddHealthChecks().AddKmip();
        if (ring is not null)
        {
            builder.Services.AddDataProtection().SetApplicationName("test")
                .PersistKeysToFileSystem(new DirectoryInfo(ring)).ProtectKeysWithKmip();
        }
        return builder.Build();
    }

    internal static string AesKey()
    {
        using IHost host = Host();
        using Client client = host.Services.GetRequiredService<Pool>().Get();
        Id id = client.CreateAesKey(256).WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Send().UniqueIdentifier!;
        client.Activate(id).Send();
        return id.Text!;
    }

    private static async Task<HealthReportEntry> Check(IHost host) =>
        (await host.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync()).Entries["kmip"];

    [Fact]
    public async Task TheHostStartsWithTheSettings()
    {
        using IHost host = Host();
        await host.StartAsync();
        using Client client = host.Services.GetRequiredService<Pool>().Get();
        Assert.NotEmpty(client.DiscoverVersions(new DiscoverVersionsRequest()).ProtocolVersions!);
        Assert.Throws<InvalidOperationException>(() => host.Services.GetRequiredService<Envelope>());
        await host.StopAsync();
    }

    [Fact]
    public void TheProgramsOwnServicesAndCodeWin()
    {
        var mine = new ClientOptions { Host = "mine" };
        using (IHost host = Host(services: services => services.AddSingleton(mine)))
        {
            Assert.Same(mine, host.Services.GetRequiredService<ClientOptions>());
        }
        HostApplicationBuilder builder = Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(new());
        builder.Configuration.AddInMemoryCollection(TestServer.Get().Settings());
        builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"), settings =>
        {
            settings.PoolSize = 1;
            settings.Client = options => options.ServerName = "from-code";
        });
        using IHost changed = builder.Build();
        Assert.Equal("from-code", changed.Services.GetRequiredService<ClientOptions>().ServerName);
        Assert.Equal(1, changed.Services.GetRequiredService<Pool>().Size);
    }

    [Fact]
    public async Task ThePoolIsDisposedWithTheHost()
    {
        Pool pool;
        using (IHost host = Host())
        {
            await host.StartAsync();
            pool = host.Services.GetRequiredService<Pool>();
            await host.StopAsync();
        }
        Assert.ThrowsAny<Exception>(() => pool.Get());
    }

    [Fact]
    public async Task Health()
    {
        var secret = new Dictionary<string, string?> { ["KmipKit:Username"] = "someone", ["KmipKit:Password"] = "very-secret" };
        using (IHost host = Host(secret))
        {
            HealthReportEntry entry = await Check(host);
            Assert.Equal(HealthStatus.Healthy, entry.Status);
            Assert.Matches(@"^\d\.\d(, \d\.\d)*$", (string)entry.Data["versions"]);
        }
        secret["KmipKit:Port"] = "1";
        using (IHost host = Host(secret))
        {
            HealthReportEntry entry = await Check(host);
            Assert.Equal(HealthStatus.Unhealthy, entry.Status);
            Assert.DoesNotContain("very-secret", entry.Description ?? "");
            Assert.DoesNotContain("very-secret", host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<KmipKitOptions>>().Value.ToString());
        }
    }

    [Theory]
    [InlineData("KmipKit:Host", "", "KmipKit:Host: not set")]
    [InlineData("KmipKit:Transport", "carrier-pigeon", "KmipKit:Transport: carrier-pigeon")]
    [InlineData("KmipKit:KmipVersion", "1.4", "KmipKit:KmipVersion: 1.4")]
    [InlineData("KmipKit:Profile", "Nobody KMS 1.0.0", "KmipKit:Profile:")]
    [InlineData("KmipKit:Key", null, "KmipKit:Key: not set")]
    [InlineData("KmipKit:PoolSize", "0", "KmipKit:PoolSize")]
    [InlineData("KmipKit:ConnectAtStart", "true", "KmipKit:ConnectAtStart: cannot connect", "1")]
    public async Task WrongSettingsSayWhichAtStart(string setting, string? value, string message, string? port = null)
    {
        var changes = new Dictionary<string, string?> { [setting] = value };
        if (port is not null)
        {
            changes["KmipKit:Port"] = port;
        }
        using IHost host = Host(changes);
        InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(() => host.StartAsync());
        Assert.Contains(message, failure.Message);
    }

    [Fact]
    public async Task DataProtectionAfterARestartAndAChangeOfTheKmsKey()
    {
        string first = AesKey();
        string ring = Directory.CreateTempSubdirectory("kmipkit-aspnetcore-ring").FullName;
        try
        {
            var settings = new Dictionary<string, string?> { ["KmipKit:Envelope:Key"] = first };
            string protectedText;
            using (IHost host = Host(settings, ring: ring))
            {
                await host.StartAsync();
                protectedText = Protector(host).Protect("hello");
                await host.StopAsync();
            }
            // On disk, sealed: no key in the clear.
            string file = Directory.GetFiles(ring, "*.xml").Single();
            Assert.Contains("encryptedKey", File.ReadAllText(file));
            Assert.DoesNotContain("<masterKey", File.ReadAllText(file));
            using (IHost host = Host(settings, ring: ring))
            {
                Assert.Equal("hello", Protector(host).Unprotect(protectedText));
            }
            // Another KMS key, the former one accepted.
            settings["KmipKit:Envelope:Key"] = AesKey();
            settings["KmipKit:Envelope:Accept:0"] = first;
            using (IHost host = Host(settings, ring: ring))
            {
                Assert.Equal("hello", Protector(host).Unprotect(protectedText));
            }
            settings.Remove("KmipKit:Envelope:Accept:0");
            using (IHost host = Host(settings, ring: ring))
            {
                Assert.ThrowsAny<Exception>(() => Protector(host).Unprotect(protectedText));
            }
            // What the envelope sealed for something else is not a key of the ring.
            settings["KmipKit:Envelope:Key"] = first;
            using (IHost host = Host(settings, ring: ring))
            {
                using Client client = host.Services.GetRequiredService<Pool>().Get();
                byte[] other = host.Services.GetRequiredService<Envelope>().Seal(client, "<key/>"u8, "other"u8);
                var decryptor = new KmipXmlDecryptor(host.Services);
                Assert.ThrowsAny<Exception>(() =>
                    decryptor.Decrypt(new XElement("encryptedKey", new XElement("value", Convert.ToBase64String(other)))));
            }
        }
        finally
        {
            Directory.Delete(ring, recursive: true);
        }
    }

    private static IDataProtector Protector(IHost host) =>
        host.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("test");

    [Fact]
    public async Task TheExampleApplication()
    {
        TestServer server = TestServer.Get();
        string ring = Directory.CreateTempSubdirectory("kmipkit-aspnetcore-example").FullName;
        try
        {
            var start = new ProcessStartInfo(
                Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = AppContext.BaseDirectory,
            };
            start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "KmipKit.AspNetCore.Example.dll"));
            foreach (KeyValuePair<string, string?> setting in server.Settings())
            {
                start.ArgumentList.Add($"--{setting.Key}={setting.Value}");
            }
            start.ArgumentList.Add($"--KmipKit:Envelope:Key={AesKey()}");
            start.ArgumentList.Add($"--KeyRing={ring}");
            using Process process = Process.Start(start)!;
            Task<string> errors = process.StandardError.ReadToEndAsync();
            string output = await process.StandardOutput.ReadToEndAsync();
            Assert.True(process.WaitForExit(120_000));
            Assert.True(process.ExitCode == 0, output + await errors);
            Assert.Contains("kmip: Healthy ", output);
            Assert.Contains("characters, unprotected: hello", output);
        }
        finally
        {
            Directory.Delete(ring, recursive: true);
        }
    }
}
