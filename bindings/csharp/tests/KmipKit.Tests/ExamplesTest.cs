#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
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
    public void RunsExampleAgainstTestServer(string exampleName)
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

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("failed to start example");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        Assert.True(proc.WaitForExit(30_000), $"example {exampleName} timed out");
        Assert.True(proc.ExitCode == 0, $"example {exampleName} exited with {proc.ExitCode}\nstdout:\n{stdout}\nstderr:\n{stderr}");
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
