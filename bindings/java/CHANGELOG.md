# Changelog: the Java binding

All notable changes to the jar `io.github.kmipkit:kmipkit` (`bindings/java`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the binding adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `pom.xml`; the tag `java-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

The jar does not carry the native library: it loads a `kmipkit_c` of the
binary interface it was generated for (`Abi.ABI_VERSION`). A fix of the
native library alone is a release of the C library, not of the jar.

## [Unreleased]

The first release, not yet made. Needs a `kmipkit_c` of ABI 1. What it has:

### Added

- Every operation, setting and feature of the C library, on the Foreign
  Function & Memory API of Java 22 (no JNI): typed requests and responses,
  clients, pools, the asynchronous pool, batches, items, listeners.
- Loading the native library from `-Dkmipkit.library.path`,
  `KMIPKIT_LIBRARY`, or where the system looks; a library of another ABI is
  refused with the file and both numbers (`-Dkmipkit.library.checkAbi=false`
  lets it in).
- `Kmip.abiVersion()` and `Kmip.libraryVersion()`.
- Server profiles and the settings of a connection, a call and a batch
  (`docs/profiles.md`, decision 0022): `Profile.find(product, version)`,
  which refuses a version the profile was not prepared for and names the
  known ones; `ClientOptions.profile`, `tagNames`, `maskNames`,
  `jsonNumbers`, `jsonDateTimes`, `structureTypes`, `xmlNamespace`,
  `textReading` and `negotiation`, besides `enumerationNames`,
  `extensionNames` and `unreadableAttributes`; the same on `Call` and on
  `Batch` (all but `negotiation`), which come before the connection's; the
  enums `TagNames`, `MaskNames`, `JsonNumbers`, `JsonDateTimes`,
  `StructureTypes`, `XmlNamespace`, `TextReading` and `Negotiation`.
  `Naming` gains `hexadecimalTags`, `maskNumbers`, `hexadecimalNumbers`,
  `hexadecimalDateTimes`, `structureTypes`, `xmlNamespace` and
  `strictReading`, and `ListenerOptions.naming` gives them to a listener.
  The hints that name a setting or a profile name the Java ones.
- Everything the Rust library has of profiles and settings: `Profile.all()`;
  `Profile.name()`, `vendor()`, `entries()` (each a `Profile.Entry` with the
  setting, its value, the versions that need it and a `Profile.Note` with
  the reason), `settings()` and `negotiation()`; `Settings`, the
  settings as one immutable value, with `or`; `ClientOptions.settings`,
  `Call.settings` and `Batch.settings`; `Client.setSettings` and
  `Client.settings()`, to change and read the settings of a client already
  connected (on a client lent by a pool, until it is given back).
- `examples/Profiles.java`: two servers, one with the profile of Cosmian
  KMS 5.30.0, the same code for both, and one request with a setting of its
  own.
- `AsyncPool.sendRaw(request)` and `sendRaw(request, call)`: the raw send
  without waiting, a `CompletableFuture<Item>` of the payload as the server
  sent it, with the same guarantee as `Client.sendRaw`.
- `ErrorKind.LISTENER_CLOSED` (13): what `Listener.accept()` throws once the
  listener is closed.
- `Client.sendRaw(request)`: the raw send without a call, as
  `AsyncPool.sendRaw(request)` and `Client.send(request)` have; it is
  `sendRaw(request, null)`.
- `keepUnreadAnswer`: the start of an answer that arrived whole and cannot
  be read (TTLV that is not valid, JSON or XML that is not KMIP) kept in
  the exception, for diagnosing a server. `ClientOptions.keepUnreadAnswer`,
  `Call.keepUnreadAnswer` and `Settings.keepUnreadAnswer` (an `Integer`:
  null says nothing, 0 keeps nothing, a number keeps up to that many
  bytes, at most `UnreadAnswer.MAX`, 1 MiB), `Batch.keepUnreadAnswer(int)`;
  `Client.setSettings` and `Client.settings()` carry it, no profile sets it.
  Off by default: the answer can hold secrets. `KmipException.unreadAnswer()`
  gives an `Optional<UnreadAnswer>` with `encoding()`, `bytes()`,
  `length()`, `isTruncated()`, `text()` and `erase()`; the message, the
  hint, `toString()` and the trace never show it, and serializing the
  exception leaves it out.

### Changed

- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding, instead of saying that a trace shows the
  message: a trace has no message for bytes that are not one.
- The hints of an answer that cannot be read (TTLV, JSON or XML) say how
  to see it: `ClientOptions.keepUnreadAnswer` or `Call.keepUnreadAnswer`,
  and `KmipException.unreadAnswer()`.
- The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) says what to do, with the
  names of this language: the profile of a server that writes names of its
  own and the raw send on a connection in TTLV (`ClientOptions.profile` and `Client.sendRaw`).
- `Profile.find` gives the product by its own name whatever name it was
  given: `Profile.find("cosmian_kms", "5.30.0").product()` is
  `"Cosmian KMS"`, and equals `Profile.find("Cosmian KMS", "5.30.0")`.
- Masks are written by the names of their bits in JSON and XML, as in
  KMIP's test cases, as the C library now does: `.maskNames(MaskNames.NUMBER)`,
  or the profile of Cosmian KMS, writes their numbers.
- A JSON or XML response that cannot be read says `the response is not
  valid KMIP JSON: ...` (it said `not a KMIP message: ...`), still
  `ErrorKind.INVALID_RESPONSE`. A request that cannot be written in XML (a
  control character in a text) is `ErrorKind.INVALID_REQUEST`, and nothing
  was sent; it was an invalid response.
- `Listener.close()` interrupts an `accept()` that waits, in any thread,
  within a few milliseconds (it throws a `KmipException` of kind
  `LISTENER_CLOSED`), then waits for it and releases the port; it used to
  wait until a server connected or the accept timeout passed. `accept()` on
  a closed listener throws the same `KmipException`; it threw
  `IllegalStateException`.
- `ListenerOptions.acceptTimeout`: null, the default, is now 5 minutes; it
  was for as long as it takes (a negative duration still is). A `TIMEOUT`
  from `accept()` is "accept again"; the examples and the guide do so.
- The layouts of every response, of `kmip_buffer`, `kmip_event`,
  `kmip_profile_entry`, `kmip_retry`, `kmip_vendor`, `kmip_transport` and
  `kmip_handler` start with `size`, as the C ABI's now do; the jar sets it
  on what it gives the library (each vendor of a list too).

### Fixed

- `Client.sendRaw` gives every attribute of the payload. With
  `UnreadableAttributes.KEEP` in the call, the connection or its profile,
  it left out the attributes a typed response would set apart, although it
  says it gives the payload as the server sent it.
