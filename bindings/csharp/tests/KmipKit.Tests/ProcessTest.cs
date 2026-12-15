#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Threading;
using Xunit;

namespace KmipKit.Tests;

/// <summary>What only a process of its own shows: loading, its end, signals (<see cref="ChildProgram"/>).</summary>
public sealed class ProcessTest
{
    [Fact]
    public void TheFirstCallMayBeAnyFunction()
    {
        var (code, output) = ChildProgram.Run("first-call");
        Assert.True(code == 0, output);
        Assert.Equal("16", output.Trim());
    }

    [Fact]
    public void ALibraryThatIsNotKmipkitIsRefusedAndForgotten()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // Another library every machine has: libc.
        }
        var (code, output) = ChildProgram.Run("other-library", "libc.so.6");
        Assert.True(code == 0, output);
        string[] lines = output.ReplaceLineEndings("\n").Trim().Split('\n');
        Assert.Equal(2, lines.Length);
        Assert.Contains("it has no kmip_abi_version", lines[0]);
        TestServer.EnsureLibraryLoaded();
        Assert.Equal(Kmip.LibraryVersion, lines[1]);
    }

    [Fact]
    public void ASinkThatNeverReturnsDoesNotHoldTheEndOfTheProcess()
    {
        var watch = Stopwatch.StartNew();
        var (code, output) = ChildProgram.Run("busy-sink");
        Assert.Equal("inside", output.Trim());
        Assert.Equal(7, code);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(60), $"{watch.Elapsed}");
    }

    [Fact]
    public void AnswersOfTheDefaultDepthAreRead()
    {
        var server = TestServer.Get();
        string port = server.Ask("deep 64")["deep ".Length..];
        var (code, output) = ChildProgram.Run("deep", port, server.DirectoryPath);
        Assert.True(code == 0, output);
        string[] lines = output.ReplaceLineEndings("\n").Trim().Split('\n');
        Assert.Equal(3, lines.Length);
        Assert.All(lines, line => Assert.Matches(@"^\w+ [56]\d True True$", line));
    }

    [Theory]
    [InlineData("INT", 130)]
    [InlineData("TERM", 143)]
    public void ASignalEndsAProbeOnceItsObjectsAreGone(string signal, int expected)
    {
        if (OperatingSystem.IsWindows())
        {
            return; // No kill there.
        }
        // A server of its own: what it stores is the probe's.
        using var server = TestServer.Start();
        using var probe = ProbeWithAnObject(server, "default");
        Signal(probe, signal);
        Assert.True(probe.WaitForExit(60_000), "the probe did not end");
        Assert.Equal(expected, probe.ExitCode);
        Assert.Equal(0, server.Stored());
    }

    [Fact]
    public void ASignalTheProgramCancelsDoesNotStopItsProbe()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var server = TestServer.Start();
        using var probe = ProbeWithAnObject(server, "own");
        Signal(probe, "INT");
        string output = probe.StandardOutput.ReadToEnd();
        Assert.True(probe.WaitForExit(60_000), "the probe did not end");
        Assert.Equal("own handler\nstopped False\n", output);
        Assert.Equal(0, probe.ExitCode);
        Assert.Equal(0, server.Stored());
    }

    private static Process ProbeWithAnObject(TestServer server, string handler)
    {
        var probe = ChildProgram.Start(
            new Dictionary<string, string?>(),
            "probe", server.Port.ToString(CultureInfo.InvariantCulture), server.DirectoryPath, handler);
        var limit = Stopwatch.StartNew();
        while (server.Stored() == 0)
        {
            Assert.False(probe.HasExited && server.Stored() == 0, $"the probe ended: {(probe.HasExited ? probe.StandardError.ReadToEnd() : "")}");
            Assert.True(limit.Elapsed < TimeSpan.FromSeconds(60), "the probe made no object");
            Thread.Sleep(5);
        }
        return probe;
    }

    private static void Signal(Process process, string signal)
    {
        using var kill = Process.Start("kill", ["-" + signal, process.Id.ToString(CultureInfo.InvariantCulture)]);
        kill.WaitForExit();
        Assert.Equal(0, kill.ExitCode);
    }
}
