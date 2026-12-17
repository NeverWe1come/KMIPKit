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
  - Full xUnit test suite, 16 runnable examples, verification battery
    (`verifications/csharp`), CI workflow, release packaging, and guide
    (`docs/csharp.md` and `docs/csharp/`).
- The package of crypto-agility, `KmipKit.Agility` (`bindings/csharp-agility`),
  may use the internals of this one (`InternalsVisibleTo`).
- `ClientOptions.Groups` sets the key exchange groups to offer, such as the
  hybrid post-quantum `X25519MLKEM768`, and `Client.TlsDetails()` says what TLS
  agreed on (`TlsDetails`: version, cipher suite, group).
- `Batch.Ephemeral(receipt)` marks a request of a batch *Ephemeral*: the server
  keeps its *Data* output instead of returning it, for a later request of the
  batch to name (`OperationData.OutputOf`). The example `ReencryptExample`
  changes the key under encrypted data with it.
- The request hook: `ClientOptions.RequestHook` and `Client.SetRequestHook` take
  a function that answers each request message with a `Verdict` (`Send`,
  `Refuse`, `Fill`). A refused request throws `ErrorKind.Refused`
  (docs/csharp/request-hook.md).
- An `AsyncPool` can be changed while it is used, from any thread:
  `AddCredential`, `RemoveCredential`, `AddVendor`, `SetUnreadableAttributes`,
  `SetSettings`, `Settings`, `SetTrace` and `SetRequestHook`
  (docs/csharp/concurrency.md).
- `AsyncPool.Over`: an `AsyncPool` over a transport of the program, an
  `IAsyncTransport`, whose `ExchangeAsync` returns a `Task<byte[]>`.
- What `Handler.OnMessage` throws is written to `System.Diagnostics.Trace`, as what
  the other functions of a `Handler` throw.
- `ListenerOptions.HandshakeTimeout`: how long a server's whole TLS handshake may
  take. Unset, the listener's `Timeout` bounds it.

### Changed

- A batch of requests of a server stops at the first that fails, as KMIP
  says, unless it says *Continue*; *Undo* is refused (*Feature Not
  Supported*). Before, the rest was always performed.
- A client's whole TLS handshake is bounded by its `Timeout`, not only each
  read and write of it. `Client.Serve` is refused at once on a client that
  opens a connection per request or uses HTTPS.

### Fixed

- With this version of the native library, a request that is not repeated (*Create*, *Encrypt*, *Sign*...) no longer
  fails because the server closed the connection while it was idle: that is
  seen before it is written, and it goes on a new connection
  ([connections](../../docs/connections.md#a-lost-connection-is-opened-again)).
- `RequestHook` and `Groups` fail with a native library from before them
  (`c-v0.4.0`), which ignored them: a request the program forbids was sent.
- The documentation said that connecting agrees on the newest version both ends
  speak: it is the one the server prefers.
- `AsyncPool.Dispose()` and `DisposeAsync()` were refused in any function the
  library calls, such as a trace of a `Client`. Now only in those an `AsyncPool`
  calls and in a `LogSink`, where they could wait for themselves.
- `Pool.Dispose()` waited for ever if several threads waited in `Get()` for a
  client the pool had lent. Now each `Get()` throws `ObjectDisposedException`.
- An `AsyncPool` disposed while `SetTrace` or `SetRequestHook` ran in another
  thread could keep the new function for the life of the process.
- A `Handler` changed while it serves goes on with the functions it had: one
  taken out failed the request.
- `Retry.MaxDelay` of zero, or of less than a millisecond, is 1 ms: it was the
  default, 30 seconds. A negative `Delay` or `MaxDelay` is an
  `ArgumentOutOfRangeException`.
- The memory for a list of a huge number of elements is measured without
  overflow.
- The logs turned on or off in a trace, a request hook or a handler wait for
  another thread that does the same.
- `OperationData.ToString()` says of which output it is.
- **Security**: `Item.ToString()` hides what the library hides: everything inside a
  *Credential Value* but who it is for, and the texts and numbers that stand
  where a secret goes.
- The `Extensions` of the answer a `Handler` gives to a *Query* are sent: they
  were left out.
- The documentation of the fields says *absent* only of those that may be.
- **Security**: a `Client`, a pool or another handle disposed by two threads at
  once while a call ran could be freed twice.
- **Security**: a list of a request another thread adds to while it is sent could
  be written past its room in memory. Its length is read once.
- A transport whose `Dispose()` disposes its own `Client` waited for itself for
  ever, and so did `Pool.Dispose()` in a callback of a lent client that another
  thread was disposing.
- A `Client` or a pool nobody disposed was never freed if its trace, its request
  hook or its transport referred to it. The `Dispose()` of the transport of a lost
  `Client` ran on the thread of the finalizers; now, as all that frees what is
  lost, on the thread pool.
- The request hook of an `AsyncPool` can change the pool when `ValidateRequest` or
  `PreviewRequest` asks it, as when a request does.
- An `IAsyncTransport` that disposed its pool after an `await`, in an exchange,
  waited for itself: it throws `InvalidOperationException`, as before the `await`.
- Logs turned on by a log sink while another thread turned them off could stay on
  with nobody told.
- **Security**: a library named by `KMIPKIT_LIBRARY` or `Kmip.LoadLibrary` that
  cannot be loaded is an error: the system's was loaded in its place. The
  `target` folders above the program, where anyone who can write there could
  leave one, are no longer searched: name the library of a clone with
  `KMIPKIT_LIBRARY`.
- A text with half of a surrogate pair is refused (`InvalidArgument`): it was
  sent with another character in its place, which could name another object.
- The lists of an `Item` and of a response cannot be changed by a cast.
- What is made only to compare, copy or read a response is not copied, nor are
  the bytes of an `OperationData` to write them: those copies of keys and data
  were left in memory. The results of a batch no longer keep its requests.
- `KeyPem` and `Pkcs12` of `ClientOptions` and `ListenerOptions` erase the copy
  they had when another, or null, is set.
- A probe that could not be prepared left a handler that made the end of the
  process wait for ever.
- A long reason to refuse a request took time and memory with the square of its
  length.
- The comments of the generated classes said of every list that null is not the
  same as empty: it is so only of the *Protection Storage Masks*.
- `Pool.Get()` in a callback of a call with a client of that pool throws
  `InvalidOperationException`: it could wait for ever for the connection of that
  call.
