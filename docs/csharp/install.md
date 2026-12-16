# Installing and running

Part of the [C# guide](../csharp.md). What the binding needs, how to add it to
a .NET project, how it locates `kmipkit_c`, and how to build or ship it.

Two things make up the binding, and a program needs both:

| | What | Where it comes from |
|---|---|---|
| `KmipKit` (`KmipKit.dll`) | The .NET 8 managed assembly. Zero external NuGet dependencies. | NuGet, as `KmipKit` ([in a .NET project](#in-a-net-project)); or built with `dotnet pack` in `bindings/csharp` ([building from source](#building-from-source)) |
| `libkmipkit_c.so` (Linux), `libkmipkit_c.dylib` (macOS), `kmipkit_c.dll` (Windows) | The library itself, in Rust, behind its C ABI. Built for one system and processor. | The archive of the C release for the platform, `kmipkit_c-<version>-<platform>.tar.gz` (`.zip` on Windows) ([from a release's files](#from-a-releases-files)); or built with `cargo build -p kmipkit-ffi` |

The NuGet package does not carry the native library. They are released apart,
each with its own version: the managed assembly needs a `kmipkit_c` of the
binary interface it was generated for (`Abi.AbiVersion`, checked against
`Kmip.AbiVersion`), see [the library and the package](#the-library-and-the-package).

## Requirements

Where the program runs:

| | Version | For |
|---|---|---|
| .NET runtime | .NET 8 (LTS) or later | Targets `net8.0` and uses source-generated `[LibraryImport]` P/Invoke and `NativeLibrary.SetDllImportResolver`. |
| OpenSSL | 3.0 or later | The shared libraries (`libssl.so.3`, `libcrypto.so.3`), for a library built from source or from a Linux archive of a C release. The macOS and Windows archives carry OpenSSL built in ([OpenSSL in the prebuilt libraries](../releases.md#openssl-in-the-prebuilt-libraries)). |

To build the NuGet package and the native library from source, also:

| | Version | For |
|---|---|---|
| .NET SDK | 8.0 or later | Building, testing and packing `bindings/csharp`. |
| Rust | 1.94 or later | Building the native library ([platforms.md](../platforms.md#what-every-language-needs)). |
| OpenSSL's headers | 3.0 or later | Building the native library. |
| A C compiler | | The Rust build of OpenSSL's bindings needs one. The C# binding itself has no C code. |

TLS is done by OpenSSL inside the native library, not by .NET's `SslStream`,
`HttpClient`, or `X509Store` ([Connecting](connecting.md#openssl-not-nets-tls)).

## In a .NET project

The NuGet package ID is **`KmipKit`**, published to NuGet by the release
workflow with the release `csharp-vX.Y.Z` ([releases](../releases.md#nuget)).
There is no release yet: until the first, [build it from source](#building-from-source).

```bash
dotnet add package KmipKit
```

Or in your `.csproj`:

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="KmipKit" Version="0.1.0" />
  </ItemGroup>
</Project>
```

Because the NuGet package has no native code inside it, provide `kmipkit_c` from
a C release archive or a build ([finding the native library](#finding-the-native-library)).
A common deployment layout is to place the native library under
`runtimes/<rid>/native/` in your build output (for example,
`runtimes/linux-x64/native/libkmipkit_c.so`,
`runtimes/osx-arm64/native/libkmipkit_c.dylib`,
`runtimes/win-x64/native/kmipkit_c.dll`), where `KmipKit` picks it up
automatically:

```xml
<ItemGroup>
  <None Include="native/linux-x64/libkmipkit_c.so"
        CopyToOutputDirectory="PreserveNewest"
        Link="runtimes/linux-x64/native/libkmipkit_c.so" />
</ItemGroup>
```

To use an unreleased commit from a local clone, pack it into a local directory
and reference that folder as a NuGet source:

```bash
dotnet pack bindings/csharp/src/KmipKit/KmipKit.csproj -c Release -o ./local-packages
dotnet add package KmipKit --source ./local-packages
```

## From a release's files

A release is two GitHub releases of the repository: the NuGet package's, tagged
`csharp-vX.Y.Z`, and the native library's, tagged `c-vA.B.C`, each with its own
version ([what a release contains](../releases.md#what-a-release-contains)).
Check what you download against the release's `SHA256SUMS` and its attestations
first ([checking a download](../releases.md#checking-a-download)).

**The native library.** It is the release the package's notes name, or a newer
one of its ABI: with an older library, a request hook or the TLS groups fail
with `NotSupportedException`, and any other option it does not know is ignored. The package
has no release yet, and `c-v0.4.0` is older than it: until the first, [build both
from source](#building-from-source). Then, unpack `kmipkit_c-A.B.C-<platform>.tar.gz` (`.zip` on
Windows) for `linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64` or
`windows-x86_64`:

| Platform | The file, in the unpacked archive | |
|---|---|---|
| Linux | `lib/libkmipkit_c.so` | Links to the system's OpenSSL 3. |
| macOS | `lib/libkmipkit_c.dylib` | OpenSSL inside. |
| Windows | `bin/kmipkit_c.dll` | OpenSSL inside. |

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/c-vA.B.C/kmipkit_c-A.B.C-linux-x86_64.tar.gz
tar -xzf kmipkit_c-A.B.C-linux-x86_64.tar.gz
export KMIPKIT_LIBRARY=$PWD/kmipkit_c-A.B.C-linux-x86_64/lib/libkmipkit_c.so
dotnet run
```

The headers, the static library and `kmipkit.pc` of the archive are for C
programs: C# needs none of them.

**The `.nupkg`, without NuGet.org.** The `csharp-vX.Y.Z` GitHub release carries
`KmipKit.X.Y.Z.nupkg`, which you can install from a local folder or push to an
internal NuGet feed.

## Building from source

For another platform, a library that links to the system's OpenSSL everywhere,
or an unreleased commit:

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release          # target/release/libkmipkit_c.so (.dylib, kmipkit_c.dll)
dotnet build bindings/csharp/KmipKit.sln -c Release
dotnet pack bindings/csharp/src/KmipKit/KmipKit.csproj -c Release -o bindings/csharp/nupkg
```

`--release` is the build to deploy (about 11 MB on Linux, versus nearly 100 MB
for a debug build in `target/debug/`). `AsyncPool` and `Probe` are in it by
default (the features `async` and `probe`). It links to the system's OpenSSL;
`--features vendored-openssl` builds OpenSSL from source inside it, which needs
Perl (and NASM on Windows).

To run the full test suite against `kmipkit-test-server`:

```bash
cargo build -p kmipkit-ffi -p kmipkit-test-server
dotnet test bindings/csharp/KmipKit.sln
```

**F# and VB.NET** call the same assembly: there are no C#-only source
generators or reflection hooks required of the caller. Nullable reference types
are annotated throughout (`#nullable enable`), and `KmipKit.xml` provides full
IntelliSense documentation. Neither F# nor VB.NET is tested by CI.

## Finding the native library

The native library is loaded once per process, on the first call that needs it
(or explicitly with `Kmip.LoadLibrary(path)`). `Library` installs a
`NativeLibrary.SetDllImportResolver` callback for the `KmipKit` assembly and
searches in this order:

| | Where | Meant for |
|---|---|---|
| 1 | The path given to `Kmip.LoadLibrary(path)` | Code that locates the native binary itself before any KMIP call. |
| 2 | The file named by the environment variable `KMIPKIT_LIBRARY` | Deployments, containers, and scripts: `KMIPKIT_LIBRARY=/opt/app/lib/libkmipkit_c.so`. |
| 3 | `<AppContext.BaseDirectory>/<file>` | A native library placed right next to the executable or `KmipKit.dll`. |
| 4 | `<AppContext.BaseDirectory>/runtimes/<rid>/native/<file>` | Standard .NET RID layout (`linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64`, `win-x64`). |
| 5 | The system dynamic loader (`NativeLibrary.TryLoad("kmipkit_c", ...)`) | System-wide installations (`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `PATH`, `/usr/lib`). |

Rows 1 and 2 name the **file**, not its directory. When `Kmip.LoadLibrary(path)`
or `KMIPKIT_LIBRARY` is set, only that file is tried: if it cannot be loaded,
loading fails at once with `DllNotFoundException` rather than silently falling
back to another copy. Calling `Kmip.LoadLibrary(path)` after the library is
already loaded throws `InvalidOperationException` (calling `Kmip.LoadLibrary()`
with `null` is a no-op once loaded).

The file's own dependencies are resolved by the operating system's loader:
OpenSSL 3 must be on the loader's search path unless the library carries OpenSSL
inside (the macOS and Windows release archives do). For a build from source on
Windows, put OpenSSL's `bin` directory in `PATH`
(`C:\Program Files\OpenSSL\bin` in CI).

When the library cannot be found or loaded, every call that touches native code
throws `DllNotFoundException`, listing every candidate path tried
([troubleshooting](troubleshooting.md#dllnotfoundexception-the-library-is-not-found)).

### The library and the package

The assembly is generated for one binary interface of the C library, its ABI
(`Abi.AbiVersion`, `1` today). When the library is loaded, `KmipKit` calls
`kmip_abi_version()` and refuses a library of another ABI with
`InvalidOperationException` naming the file and both ABI numbers
([troubleshooting](troubleshooting.md#the-library-has-another-abi)). A library
without that function is refused the same way.
`Kmip.AbiVersion` gives the loaded library's ABI and `Kmip.LibraryVersion` its
version string.

`Kmip.HasAsync` and `Kmip.HasProbe` report whether the loaded `kmipkit_c`
exports the optional `async` and `probe` features. Calling `AsyncPool.Open` or
`Probe.Run` against a library built without the corresponding feature throws
`NotSupportedException`.

A package and a library work together when they have the same ABI and the
library is the release the package was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)).

## NativeAOT compatibility

`KmipKit.csproj` sets `<IsAotCompatible>true</IsAotCompatible>` and uses
source-generated `[LibraryImport("kmipkit_c")]` P/Invoke declarations and
`[UnmanagedCallersOnly]` function pointers for all native callbacks. There is no
runtime marshalling reflection, no `Marshal.GetFunctionPointerForDelegate`, and
no dynamic code generation. Publishing a consumer application with
`<PublishAot>true</PublishAot>` works without trimming warnings from `KmipKit`.
Because the native library is still loaded dynamically via `NativeLibrary`,
ship `kmipkit_c` alongside the NativeAOT binary (next to the executable or in
`runtimes/<rid>/native/`).

## What to ship

| | |
|---|---|
| `KmipKit.dll` | Included automatically by `dotnet publish` from the NuGet package. |
| The native library | One build per OS and architecture the program runs on, of matching ABI (`Abi.AbiVersion`): next to the app, in `runtimes/<rid>/native/`, or pointed to by `KMIPKIT_LIBRARY` or `Kmip.LoadLibrary(path)`. |
| OpenSSL 3 | Installed on the machine or container image for Linux release archives or any build from source; the macOS and Windows C release archives carry OpenSSL inside. |

On Linux the native library also links to the glibc it was built against: build
on a system no newer than the oldest target system. The Linux release archives
require glibc 2.34 or newer (RHEL 9, Debian 12, Ubuntu 22.04 and newer). Alpine
(musl) is not tested.

## Where it is tested

On every change, and every week, `.github/workflows/csharp.yml` builds
`kmipkit_c` and `kmipkit-test-server`, runs `cargo xtask csharp --check`, runs
`dotnet build`, `dotnet test`, and `dotnet pack` on three platforms with .NET 8:

| | .NET 8 (`8.0.x`) |
|---|:---:|
| Linux x86-64 (`ubuntu-latest`) | yes |
| macOS arm64 (`macos-latest`) | yes |
| Windows x86-64 (`windows-latest`) | yes |

What no job covers (Linux arm64, musl, 32-bit systems, .NET 9+) is in
[platforms.md](../platforms.md#what-is-not-tested).
