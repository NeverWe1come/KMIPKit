# Changelog: the Go module

All notable changes to the Go module `github.com/NeverWe1come/KMIPKit-Final/bindings/go` are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the module adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `version.go` (`ModuleVersion`); the tag `bindings/go/vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

The module is compiled against the headers of the C library and runs with
its shared library: the notes of each release say which release of
`kmipkit_c` (and which ABI) it needs.

## [Unreleased]

The first release, not yet made. Needs a `kmipkit_c` of ABI 1. What it has:

### Added

- Every operation, setting and feature of the C library through cgo:
  typed requests and responses, clients, pools, the asynchronous pool,
  batches, items, listeners; contexts and goroutines.
- Linking with pkg-config, or with `CGO_CFLAGS` and `CGO_LDFLAGS` (tag
  `kmipkit_manual`); without the asynchronous pool (tag
  `kmipkit_no_async`).
- A program built for one ABI stops when it starts with a library of
  another, saying which file it loaded and both numbers.
- `ABI`, `ABIVersion()`, `LibraryVersion()` and `ModuleVersion`.
- Server profiles and the settings of a connection, a call and a batch
  ([docs/profiles.md](../../docs/profiles.md)): `Profile` and
  `FindProfile(product, version)` (an error naming the known versions for
  any other), `Options.Profile`; the settings `TagNames`, `MaskNames`,
  `JSONNumbers`, `JSONDateTimes`, `StructureTypes`, `XMLNamespace`,
  `TextReading` and `Negotiation`, with their constants, as fields of
  `Options` (and so of `Pool` and `AsyncPool`); those that concern one
  message (and `EnumerationNames`, `ExtensionNames`,
  `UnreadableAttributes`) as fields of `CallOptions` and `Batch`, which
  come before the connection's, which come before its profile's;
  `ListenerOptions.Naming`, and the flags `HexadecimalTags`, `MaskNumbers`,
  `HexadecimalNumbers`, `HexadecimalDateTimes`, `StructureTypes`,
  `XMLNamespace` and `StrictReading` of `Naming`. Masks are written by the
  names of their bits in JSON and XML unless told (`MaskNamesNumber`, or
  the Cosmian KMS profile), as the C library now does.
- Everything the Rust library has of profiles and settings: `Profiles()`
  lists the profiles of the library, and each `Profile` says what it sets
  and why (`Name`, `Vendor`, `Entries` with `ProfileEntry` and
  `ProfileNote`, `Settings`, `Negotiation`); `Settings`, the eleven settings
  of a connection, a call and a batch as one value, with `Settings.Or`,
  `Options.SetSettings`, `CallOptions.SetSettings` and `Batch.SetSettings`;
  `Client.SetSettings` and `Client.Settings`, to change the settings of a
  client already connected (on a client lent by a `Pool`, until it is
  given back). The example `examples/profiles`: two servers that need
  different things, with the same code.
- `AsyncPool.SendRaw(ctx, request, options)` and `AsyncPool.GoRaw(request,
  options, done)`: the raw send through the asynchronous pool, with the same
  guarantee as `Client.SendRaw`; `Pending.Payload` holds the payload of
  `GoRaw`.
- `StatusListenerClosed` (13): what `Listener.Accept()` fails with once the
  listener is closed.
- `KeepUnreadAnswer`, a field of `Options`, `CallOptions`, `Batch` and
  `Settings`: keeps the start of an answer that arrived whole and cannot be
  read (TTLV that is not valid, JSON or XML that is not KMIP) in the error,
  up to that many bytes (at most `UnreadAnswerMax`, 1 MiB); 0 says
  nothing, negative keeps nothing. Off by default, since the answer can
  hold secrets; no profile sets it. `Error.UnreadAnswer()` gives it, an
  `*UnreadAnswer` with `Encoding`, `Bytes` (a `Secret`), `Length`,
  `Truncated`, `Text` and `Wipe`, which prints as its sizes only; nothing
  else of the error shows it. The hint of such an answer names the
  setting.

### Changed

- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding, instead of saying that a trace shows the
  message: a trace has no message for bytes that are not one.
- The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) says what to do, with the
  names of this language: the profile of a server that writes names of its
  own and the raw send on a connection in TTLV (`Options.Profile` and `Client.SendRaw`).
- `FindProfile` gives the product as the library names it
  (`"Cosmian KMS"` for `"cosmian_kms"` or `"cosmian kms"`), so that two
  profiles found by different spellings are equal.
- A JSON or XML response that cannot be read says `the response is not
  valid KMIP JSON: ...` (it said `not a KMIP message: ...`), still
  `StatusInvalidResponse`. A request that cannot be written in XML (a
  control character in a text) is `StatusInvalidRequest`, and nothing was
  sent; it was an invalid response.
- `Listener.Close()` interrupts an `Accept()` that waits, in any goroutine,
  within a few milliseconds (it fails with `StatusListenerClosed`), then
  waits for it and releases the port; it used to wait until a server
  connected or the accept timeout passed. `Accept()` on a closed listener
  fails with `StatusListenerClosed`; it failed with `StatusInvalidArgument`.
- `ListenerOptions.AcceptTimeout`: 0, the default, is now 5 minutes;
  negative waits for as long as it takes (it was 0 or negative). A
  `StatusTimeout` from `Accept()` is "accept again"; the examples and the
  guide do so.
- The responses, buffers, retries, vendors (each of a list), transports
  and handlers the module gives the library have their `size` set, as the
  C ABI now requires.
- Installing: the repository's Git history is in SHA-1 now (it was in
  SHA-256), and Go 1.24 fetches the module from Git itself too
  (`GOPROXY=direct`, `GOPRIVATE`), not only through the proxy
  (docs/go/install.md). Every commit has a new name, so a new
  pseudo-version; those of the old history are only in the proxy's cache
  (docs/go/troubleshooting.md).

### Fixed

- `Client.SendRaw` gives every attribute of the payload. With
  `UnreadableAttributesKeep` in the call, the connection or its profile,
  it left out the attributes a typed response would set apart, although it
  says it gives the payload as the server sent it.
