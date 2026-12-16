#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace KmipKit;

/// <summary>
/// Locates and loads the native library (<c>kmipkit_c</c>) once for the process,
/// verifies its ABI version, and checks optional features (<c>async</c>, <c>probe</c>).
/// </summary>
internal static class Library
{
    internal const string EnvironmentVariable = "KMIPKIT_LIBRARY";

    private static readonly object Sync = new();
    private static bool _resolverRegistered;
    private static nint _handle;
    private static bool _hasAsync;
    private static bool _hasProbe;
    private static string? _explicitPath;
    private static bool _checkAbi = true;

    static Library()
    {
        EnsureResolver();
    }

    internal static void EnsureResolver()
    {
        lock (Sync)
        {
            if (_resolverRegistered)
            {
                return;
            }
            NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve);
            _resolverRegistered = true;
        }
    }

    internal static void Load(string? path = null, bool checkAbi = true)
    {
        EnsureResolver();
        lock (Sync)
        {
            if (_handle != 0)
            {
                if (path is null)
                {
                    return;
                }
                throw new InvalidOperationException("the KMIPKit library is already loaded");
            }
            string? pathBefore = _explicitPath;
            bool checkBefore = _checkAbi;
            _explicitPath = path;
            _checkAbi = checkAbi;
            try
            {
                _ = LoadLocked();
            }
            catch
            {
                // A path that failed is not what every later load tries.
                _explicitPath = pathBefore;
                _checkAbi = checkBefore;
                throw;
            }
        }
    }

    internal static bool HasAsync
    {
        get
        {
            EnsureLoaded();
            return _hasAsync;
        }
    }

    internal static bool HasProbe
    {
        get
        {
            EnsureLoaded();
            return _hasProbe;
        }
    }

    internal static void RequireAsync()
    {
        if (!HasAsync)
        {
            throw new NotSupportedException(
                "the KMIPKit library was built without its asynchronous pool (feature async)");
        }
    }

    /// <summary>
    /// Fails if the library is from before the request hook and the groups of TLS: it would pass over those
    /// options without a word, and a request the program forbids would be sent.
    /// </summary>
    internal static void RequireRequestHook()
    {
        EnsureLoaded();
        if (!NativeLibrary.TryGetExport(_handle, "kmip_client_set_request_hook", out _))
        {
            throw new NotSupportedException(
                "the KMIPKit library is older than the options RequestHook and Groups, and would ignore them: "
                + "use a newer release of kmipkit_c");
        }
    }

    internal static void RequireProbe()
    {
        if (!HasProbe)
        {
            throw new NotSupportedException(
                "the KMIPKit library was built without the profile probe (feature probe)");
        }
    }

    internal static void EnsureLoaded()
    {
        if (Volatile.Read(ref _handle) != 0)
        {
            return;
        }
        EnsureResolver();
        lock (Sync)
        {
            if (_handle == 0)
            {
                _ = LoadLocked();
            }
        }
    }

    private static nint Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != Native.LibraryName)
        {
            return 0;
        }
        lock (Sync)
        {
            if (_handle != 0)
            {
                return _handle;
            }
            return LoadLocked();
        }
    }

    private static nint LoadLocked()
    {
        var problems = new List<string>();
        foreach (var candidate in Candidates(_explicitPath))
        {
            if (NativeLibrary.TryLoad(candidate, out var loaded))
            {
                VerifyAndAccept(loaded, candidate);
                return loaded;
            }
            problems.Add(candidate);
        }
        if (!IsNamed(_explicitPath) && NativeLibrary.TryLoad(Native.LibraryName, typeof(Native).Assembly, null, out var sys))
        {
            VerifyAndAccept(sys, Native.LibraryName);
            return sys;
        }
        throw new DllNotFoundException(
            "the KMIPKit C library (kmipkit_c) cannot be loaded; build it with "
            + "`cargo build -p kmipkit-ffi` and set " + EnvironmentVariable
            + " or call Kmip.LoadLibrary(path). Tried: " + string.Join("; ", problems));
    }

    private static unsafe void VerifyAndAccept(nint loaded, string source)
    {
        if (_checkAbi)
        {
            if (!NativeLibrary.TryGetExport(loaded, "kmip_abi_version", out var abiSym))
            {
                // Not kmipkit_c, or one from before it had an ABI number: none of its functions is called.
                NativeLibrary.Free(loaded);
                throw new InvalidOperationException(
                    $"{source}: not a KMIPKit C library this C# binding can use: it has no kmip_abi_version");
            }
            var abiFn = (delegate* unmanaged[Cdecl]<uint>)abiSym;
            uint found = abiFn();
            if (found != Abi.AbiVersion)
            {
                NativeLibrary.Free(loaded);
                throw new InvalidOperationException(
                    $"{source}: KMIPKit C library has ABI version {found}, "
                    + $"but this C# binding was generated for ABI version {Abi.AbiVersion}");
            }
        }
        _hasAsync = NativeLibrary.TryGetExport(loaded, "kmip_async_pool_new", out _);
        _hasProbe = NativeLibrary.TryGetExport(loaded, "kmip_probe_run", out _);
        Volatile.Write(ref _handle, loaded);
        Logs.ApplyEnvironmentDefault(loaded);
    }

    /// <summary>
    /// Whether the program or the environment says which file it is: then no other is tried, nor the system's.
    /// </summary>
    internal static bool IsNamed(string? explicitPath, string variable = EnvironmentVariable) =>
        !string.IsNullOrEmpty(explicitPath) || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable(variable));

    /// <summary>Where the library <paramref name="name"/> may be, whose file <paramref name="variable"/> may name.</summary>
    internal static IEnumerable<string> Candidates(
        string? explicitPath,
        string variable = EnvironmentVariable,
        string name = Native.LibraryName)
    {
        if (!string.IsNullOrEmpty(explicitPath))
        {
            yield return explicitPath;
            yield break;
        }
        var fromEnv = Environment.GetEnvironmentVariable(variable);
        if (!string.IsNullOrEmpty(fromEnv))
        {
            yield return fromEnv;
            yield break;
        }
        string file = NativeFileName(name);
        string baseDir = AppContext.BaseDirectory;
        yield return Path.Combine(baseDir, file);
        string rid = RuntimeRid();
        yield return Path.Combine(baseDir, "runtimes", rid, "native", file);
    }

    internal static string NativeFileName(string name = Native.LibraryName)
    {
        if (OperatingSystem.IsWindows())
        {
            return $"{name}.dll";
        }
        if (OperatingSystem.IsMacOS())
        {
            return $"lib{name}.dylib";
        }
        return $"lib{name}.so";
    }

    private static string RuntimeRid()
    {
        string os = OperatingSystem.IsWindows() ? "win"
            : OperatingSystem.IsMacOS() ? "osx"
            : "linux";
        string arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
        };
        return $"{os}-{arch}";
    }
}

internal static unsafe partial class Native
{
    // The first call of the library may be any function, not one that goes through Library:
    // the resolver (KMIPKIT_LIBRARY, the ABI check) is there before every one of them.
    static Native()
    {
        Library.EnsureResolver();
    }
}
