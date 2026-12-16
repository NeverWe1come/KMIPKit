#nullable enable

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace KmipKit;

/// <summary>
/// Callback receiving a log line from the native KMIPKit library.
/// </summary>
public delegate void LogSink(LogLevel level, string target, string message);

/// <summary>
/// Manages the native library's log sink and verbosity level.
/// By default logs are off unless enabled via <see cref="Kmip.EnableLogging"/> or <c>KMIPKIT_LOG</c>.
/// </summary>
internal static class Logs
{
    private const string Prefix = "KmipKit";
    private const string HintMarker = "; hint: ";

    /// <summary>How long the end of the process waits for the sinks that are running.</summary>
    private static readonly TimeSpan LastLines = TimeSpan.FromSeconds(2);

    private static readonly object Sync = new();

    /// <summary>Whether this thread is in <see cref="Deliver"/>.</summary>
    [ThreadStatic]
    private static bool _inLine;

    private static volatile LogSink? _sink;
    private static int _hooked;
    private static volatile bool _ended;

    internal static void Enable(LogLevel level, LogSink? sink = null)
    {
        if (level == LogLevel.Off)
        {
            Disable();
            return;
        }
        RunGuarded(() =>
        {
            if (!_ended && Interlocked.Exchange(ref _hooked, 1) == 0)
            {
                AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
            }
            if (_ended)
            {
                return;
            }
            LogSink? before = _sink;
            LogSink given = sink ?? DefaultSink;
            _sink = given;
            uint status = Native.kmip_log_set((uint)level, Upcalls.LogPtr, 0);
            if (status != 0)
            {
                // Unless a sink, which does not wait here, set another meanwhile.
                Interlocked.CompareExchange(ref _sink, before, given);
                throw KmipException.OfBinding(ErrorKindExtensions.FromStatus(status), "the library refused the log level");
            }
            if (_ended)
            {
                Native.kmip_log_set(Abi.LogOff, 0, 0);
            }
        });
    }

    internal static void Disable()
    {
        RunGuarded(() =>
        {
            _sink = null;
            Native.kmip_log_set(Abi.LogOff, 0, 0);
        });
    }

    internal static LogLevel CurrentLevel() => (LogLevel)Native.kmip_log_level();

    internal static void Deliver(uint level, string? target, string? text)
    {
        var sink = _sink;
        if (sink is null || text is null)
        {
            return;
        }
        string mappedTarget = MapTarget(target);
        string mappedText = TranslateLine(level, text);
        // The library drops the lines a sink causes: never one in another.
        _inLine = true;
        try
        {
            sink((LogLevel)level, mappedTarget, mappedText);
        }
        finally
        {
            _inLine = false;
        }
    }

    internal static string MapTarget(string? target)
    {
        if (string.IsNullOrEmpty(target) || (target != "kmipkit" && !target.StartsWith("kmipkit::", StringComparison.Ordinal)))
        {
            return Prefix;
        }
        return Prefix + target["kmipkit".Length..].Replace("::", ".");
    }

    internal static string TranslateLine(uint level, string line)
    {
        if (level != Abi.LogError)
        {
            return line;
        }
        int idx = line.IndexOf(HintMarker, StringComparison.Ordinal);
        if (idx < 0)
        {
            return line;
        }
        return line[..idx] + (CNames.Translate(line[idx..]) ?? line[idx..]);
    }

    internal static unsafe void ApplyEnvironmentDefault(nint libraryHandle)
    {
        // The native library itself honours KMIPKIT_LOG and KMIPKIT_LOG_FILE on initialization,
        // so nothing extra is needed unless a managed sink is installed.
        _ = libraryHandle;
    }

    private static void DefaultSink(LogLevel level, string target, string message)
    {
        Trace.WriteLine($"[{level}] {target}: {message}");
    }

    private static void RunGuarded(Action action)
    {
        // A sink does not wait: whoever has the lock may be waiting for that sink.
        if (_inLine)
        {
            action();
            return;
        }
        lock (Sync)
        {
            action();
        }
    }

    private static void OnProcessExit(object? sender, EventArgs e)
    {
        _ended = true;
        var off = new Thread(() =>
        {
            try
            {
                Disable();
            }
            catch
            {
                // Process is exiting.
            }
        })
        { IsBackground = true };
        off.Start();
        // Turning the logs off waits for the sinks that are running, and one may never return.
        off.Join(LastLines);
    }
}
