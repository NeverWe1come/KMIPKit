#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Xunit;

namespace KmipKit.Tests;

public sealed class ExamplesTest
{
    [Theory]
    [InlineData("Quickstart")]
    [InlineData("Connect")]
    [InlineData("BatchExample")]
    [InlineData("PoolExample")]
    [InlineData("AsyncPoolExample")]
    [InlineData("Diagnostics")]
    public void RunsExampleAgainstTestServer(string exampleName) => Run(exampleName);

    /// <summary>What the guide shows after the marker <c>output: Name</c> is what the example prints.</summary>
    [Theory]
    [InlineData("ReencryptExample", "batches.md")]
    [InlineData("RequestHookExample", "request-hook.md")]
    public void PrintsWhatTheGuideShows(string exampleName, string page)
    {
        string text = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "docs", "csharp", page));
        Match shown = Regex.Match(text, $@"<!-- output: {exampleName} -->\s*```text\r?\n(.*?)```", RegexOptions.Singleline);
        Assert.True(shown.Success, $"{page} does not show what {exampleName} prints");
        // The fake server numbers its objects from the start of the tests; and Windows ends lines with \r\n.
        static string[] Lines(string output) =>
            Regex.Replace(output, @"fake-\d+", "fake-1").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(Lines(shown.Groups[1].Value), Lines(Run(exampleName)));
    }

    /// <summary>The probe example takes KMIP_PORT and KMIP_TRACE, which the connection of a probe cannot.</summary>
    [Fact]
    public void RunsTheProbeExample()
    {
        string[] ports = TestServer.Get().Ask("probe cosmian").Split(' ');
        Run("ProbeExample", ("KMIP_PORT", ports[1]), ("KMIP_HTTPS_PORT", ports[2]), ("KMIP_TRACE", "1"));
    }

    private static string Run(string exampleName, params (string Name, string Value)[] more)
    {
        var server = TestServer.Get();
        string examplesDll = LocateExamplesAssembly();
        string libPath = LocateNativeLibrary();

        var psi = new ProcessStartInfo(LocateDotnet())
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(examplesDll);
        psi.ArgumentList.Add(exampleName);
        psi.Environment["KMIPKIT_LIBRARY"] = libPath;
        psi.Environment["KMIP_HOST"] = "localhost";
        psi.Environment["KMIP_PORT"] = server.Port.ToString(CultureInfo.InvariantCulture);
        psi.Environment["KMIP_CA"] = server.FilePath("ca.pem");
        psi.Environment["KMIP_CERT"] = server.FilePath("client.pem");
        psi.Environment["KMIP_KEY"] = server.FilePath("client.key");

        foreach ((string name, string value) in more)
        {
            psi.Environment[name] = value;
        }

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("failed to start example");
        // Both at once: a full pipe would stop the example.
        Task<string> errors = proc.StandardError.ReadToEndAsync();
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = errors.GetAwaiter().GetResult();
        Assert.True(proc.WaitForExit(30_000), $"example {exampleName} timed out");
        Assert.True(proc.ExitCode == 0, $"example {exampleName} exited with {proc.ExitCode}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        return stdout;
    }

    internal static string LocateDotnet()
    {
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(processPath) && Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return processPath;
        }
        string homeDotnet = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".dotnet",
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "dotnet.exe" : "dotnet");
        return File.Exists(homeDotnet) ? homeDotnet : "dotnet";
    }

    private static string LocateExamplesAssembly()
    {
        string root = TestServer.RepositoryRoot();
        foreach (string config in new[] { "Debug", "Release" })
        {
            string dll = Path.Combine(root, "bindings", "csharp", "examples", "bin", config, "net8.0", "KmipKit.Examples.dll");
            if (File.Exists(dll))
            {
                return dll;
            }
        }
        throw new FileNotFoundException("KmipKit.Examples.dll not found; build bindings/csharp/KmipKit.sln first");
    }

    internal static string LocateNativeLibrary()
    {
        string? env = Environment.GetEnvironmentVariable("KMIPKIT_LIBRARY");
        if (!string.IsNullOrEmpty(env)) return env;
        string root = TestServer.RepositoryRoot();
        string file = Library.NativeFileName();
        foreach (string profile in new[] { "debug", "release" })
        {
            string candidate = Path.Combine(root, "target", profile, file);
            if (File.Exists(candidate)) return candidate;
        }
        return file;
    }
}
