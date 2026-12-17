# Changelog: the C# binding

All notable changes to the NuGet package `KmipKit` (`bindings/csharp`) are
documented here. The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

A change to the binding adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and bumps
`<Version>` in `src/KmipKit/KmipKit.csproj`; the tag `csharp-vX.Y.Z` and the
GitHub release are then made by the release workflow
([docs/releases.md](../../docs/releases.md)).

The NuGet package does not bundle the native library: it loads a `kmipkit_c` of
the binary interface it was generated for (`Abi.AbiVersion`).

## [Unreleased]

## [1.0.0] - 2026-12-17

The first release of KMIPKit for C#, with everything the other languages have.
It needs .NET 8 or later and the library `kmipkit_c` 1.0.0 (`c-v1.0.0`, ABI 1)
or a newer one of that ABI, which the package does not carry
([installation](https://github.com/garaguv/KMIPKit/blob/csharp-v1.0.0/docs/csharp/install.md)).

### Added

- `Client`, with a method per operation of KMIP 2.0, 2.1 and 3.0, over TLS or
  HTTPS, in TTLV, JSON or XML, and the shortcuts of the other languages
  (`CreateAesKey`, `Encrypt`, `Retire`...).
- `AsyncPool`, the same operations as `Task`s that take a `CancellationToken`;
  `Pool`, connections shared by threads; and `Batch`, several requests in one
  message, with *Ephemeral* output (`Batch.Ephemeral`).
- `Profile` and `Settings`: what a server needs beyond the standard, per
  connection or per call; and `Probe`, which measures it and writes the
  profile.
- The request hook (`ClientOptions.RequestHook`), which sees each request
  before it leaves and sends, refuses or completes it. The package
  `KmipKit.Agility` applies its policies with it.
- The key exchange groups of TLS (`ClientOptions.Groups`), such as the hybrid
  post-quantum `X25519MLKEM768`, and what TLS agreed on (`Client.TlsDetails`).
- `Handler` and `Listener`, which answer what a server sends (*Put*, *Notify*,
  *Query*).
- `KmipException` and the exceptions under it, by kind and with a hint; the
  library's logs, which never show a key or a password; and traces.
- The constants of the specification (`KmipKit.Spec`) and of the vendors the
  library knows (`KmipKit.Vendors`).
- No dependency on another package, and nothing that keeps a program from
  native AOT.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/csharp-v1.0.0...HEAD
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-v1.0.0
