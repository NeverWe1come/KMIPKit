# Changelog: the C# binding

All notable changes to the NuGet package `KmipKit` (`bindings/csharp`) are
documented here. The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version is 0.x, a MINOR version may break.

A change to the binding adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and bumps
`<Version>` in `src/KmipKit/KmipKit.csproj`; the tag `csharp-vX.Y.Z` and the
GitHub release are then made by the release workflow
([docs/releases.md](../../docs/releases.md)).

The NuGet package does not bundle the native library: it loads a `kmipkit_c` of
the binary interface it was generated for (`Abi.AbiVersion`).

## [Unreleased]

### Added

- Initial C# (.NET 8) binding (`KmipKit`) with full parity with the Rust, Java,
  Python, and Go bindings:
  - Source-generated `[LibraryImport("kmipkit_c")]` interop (`IsAotCompatible=true`,
    zero external runtime dependencies).
  - Code generator `cargo xtask csharp` generating all 66 KMIP request/response
    types, `IOperations`, `IAsyncOperations`, `Native`, `Structs`, `Abi`,
    `ErrorKind`, `KmipKit.Spec.*` constants, `KmipKit.Vendors.Cosmian`, and
    `c-names.txt` error-hint identifier translation.
  - Complete runtime: `Client`, `ClientOptions`, `Pool`, `AsyncPool`, `Batch`,
    `BatchResults`, `Receipt<T>`, all 24 fluent shortcuts (`IShortcuts`,
    `IAsyncShortcuts`, `RetireCall<T>`), `Profile`, `DetectedProfile`, `Probe`,
    `ProbeOptions`, `ProbeResult`, `Listener`, `ListenerOptions`, `Connection`,
    `Handler`, `Kmip`, `Item`, `Attributes`, `Structures`, `CryptographicParameters`,
    `CosmianCertificateAttributes`, `KmipException` / `KmipServerException` /
    `KmipLibraryException`, `UnreadAnswer`, `KmipRefusal`, and native logging.
  - Full xUnit test suite, 15 runnable examples, verification battery
    (`verifications/csharp`), CI workflow, release packaging, and guide
    (`docs/csharp.md` and `docs/csharp/`).
