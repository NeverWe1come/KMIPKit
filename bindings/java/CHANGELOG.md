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
- Builders for the structures almost every program sends, each giving the
  `Item` the C library builds, as the Rust API does, so that no tag is
  written by hand: `CryptographicParameters` (a setter per field, KMIP
  3.0's too, and `item()`); `Structures.name`, `revocationReason`,
  `cryptographicDomainParameters`, `keyBlock`, `symmetricKey`,
  `privateKey`, `publicKey`, `secretData` and `certificate`.
- `ProtocolVersion`, a record (`major`, `minor`): `ProtocolVersion.of(item)`
  and `ProtocolVersion.all(response.protocolVersions())` read the answer of
  Discover Versions, versions this library does not speak too;
  `toString()` is `"2.1"`; `of(KmipVersion)`, `kmipVersion()`, `item()`
  and `compareTo`.
- `io.github.kmipkit.vendors.CosmianCertificateAttributes`: Cosmian KMS's
  Certificate Attributes, the subject of Certify as Cosmian KMS 5.30.0
  reads it (it refuses KMIP's standard attributes), with its 24 fields
  (`subjectCn`... `issuerDnQualifier`), `subject(commonName)` and `item()`;
  the same item as Rust's `vendors::cosmian::CertificateAttributes`.
- `examples/Quickstart.java` sets the server's profile from
  `KMIP_PROFILE` (`"Cosmian KMS 5.30.0"`); the guide shows setting it in
  its first pages.
- The shortcuts of the Rust client, with its names in Java's case
  (`docs/java/shortcuts.md`, decision 0028): the 24 starts of
  `docs/shortcuts.md` on `Client` (the interface `Shortcuts`) and on
  `AsyncPool` (`AsyncShortcuts`), from `createAesKey(256)` to
  `macVerify(id, data, mac)`, each taking an identifier as a `String` or an
  `Id`; they return `CreateCall`, `GetCall`, `EncryptCall`... (and
  `OperationCall` for the operations with nothing to refine), generic in
  what `send()` returns: the response from a `Client`, its
  `CompletableFuture` from an `AsyncPool`. Their methods are Rust's
  refinements (`name`, `attribute`, `usage`, `keyFormat`, `wrappedWith`,
  `compromisedAt`, `parameters`, `iv`, `additionalData`, `tag`,
  `firstPart`...), and every one has `send`, `request`, `with`, `call`,
  `asynchronous`, `extensionField`, `validate` and `preview`. They build
  the request of the request form, with the same defaults as Rust. The
  examples use them; `Diagnostics.java` keeps the request form. A start
  shares its name with the method of the request form where Rust's does
  (`register(Item)`, `register(RegisterRequest)`).
- **Breaking** (source only, before any release): where a start shares its
  name and its number of arguments with the method of the request form
  (`register`, `get`, `getAttributes`, `activate`, `destroy`, `reKey`,
  `reKeyKeyPair`, `certify`, on `Client` and `AsyncPool`), a `null`
  literal as the argument no longer compiles
  (*reference to register is ambiguous*); neither method takes null. A
  variable of the request's type chooses the request form, as before
  (docs/java/shortcuts.md, "Starting calls").
- `deleteAttribute(id, Item)` on `Client` and `AsyncPool` and
  `GetAttributesCall.attribute(Item)`: the attribute named by an
  *Attribute Reference* item, sent as it is, beside the overloads that
  take a tag. A vendor's attribute named by its vendor and name (Rust's
  `AttributeReference::Vendor`) is asked for and deleted with the
  shortcuts, as in Rust and Python
  ([docs/java/vendors.md](../../docs/java/vendors.md#vendor-attributes-by-vendor-and-name)).
- `client.retire(id, reason)`, a `RetireCall` with `.state(..)` and
  `send()`: Rust's `client.retire`, over `kmip_retire`.
- `asyncPool.retire(id, reason)`: the same without waiting, over
  `kmip_async_retire`; its `send()` returns a
  `CompletableFuture<DestroyResponse>`. `RetireCall` is now
  `RetireCall<T>`, typed by what `send()` returns, as the other shortcuts
  are: `RetireCall<DestroyResponse>` from a `Client`.
- `KmipException.from(Throwable)`: the `KmipException` inside a
  `CompletionException` or an `ExecutionException` (what `join()`, `get()`,
  `exceptionally` and `handle` give from a future of an `AsyncPool`), as an
  `Optional`.
- `ClientOptions.connectRetry(Retry)`: Rust's `ClientBuilder::connect_retry`.
- `ClientOptions.exchangeTimeout(Duration)`: the longest a whole exchange
  may take (writing a request and reading its whole response), which
  `timeout` alone, a bound on each read and write, does not set. Null, the
  default, or negative: no bound; zero is refused. When it passes the call
  fails with `TIMEOUT`, and is sent again only as `retry` says. Rust's
  `ClientBuilder::exchange_timeout`.
- `identifierCheck`: a response to an operation on one object (Get,
  Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Get Attributes...)
  must carry the Unique Identifier its request named, or the call fails
  with `INVALID_RESPONSE`; in a batch, a request by an ID placeholder or by
  an earlier item must be answered with an identifier an earlier item
  returned. The enum `IdentifierCheck` (`MATCH`, the default, and `OFF`,
  which compares nothing, for a server that writes identifiers in a form of
  its own); `ClientOptions.identifierCheck`, `Call.identifierCheck`,
  `Batch.identifierCheck` and `Settings.identifierCheck`, which
  `Client.setSettings` and `Client.settings()` carry. No profile sets it.
  Nothing changes on the wire. Its hint names the Java setters.
- The tests take the test server from `KMIPKIT_TEST_SERVER` when it names
  one, instead of building it with cargo.

### Changed

- `Client.addVendor`: besides checking requests against the product's
  version, from now on the product's names in JSON and XML (tags,
  enumerations...) are written and read as that product does, as a vendor
  given in the options does from the start.
- `AsyncPool.validateRequest` and `previewRequest` need no connection of
  the pool: they neither open one nor wait for one, and may be called from
  any thread, from what a future runs on the library's thread included.
- A client over a transport of the caller (`Client.over`) closes the
  transport (`Transport.close()`) as soon as an exchange fails, not only
  when the client is closed, and every later call fails with `CONNECTION`
  without sending anything: a new client over a new transport is needed.
- A panic of the native library (a defect) no longer ends the process
  (the C library's change): a call throws a `KmipException` of the kind
  `INTERNAL`, a request of an `AsyncPool` that the library loses completes
  its future with one instead of never, and a getter of the library
  returns an empty value (docs/java/safety.md).
- `Listener.bind` refuses half an identity (`certificateFile` without
  `keyFile`, `certificatePem` without `keyPem`) with `INVALID_ARGUMENT`,
  as `Client.connect` does (the C library's change); before, it was left
  out in silence.
- `ClientOptions.toString()` shows `connectTimeout` and `exchangeTimeout`.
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
- The examples and the guide build *Cryptographic Parameters*, *Revocation
  Reason*, *Name*, the objects of Register and Cosmian's Certificate
  Attributes with the new builders, and read Discover Versions with
  `ProtocolVersion`.
- The published pom (the one `mvn install` installs and Maven Central
  serves) is flattened by `flatten-maven-plugin`: the coordinates, the
  project's description, licence, developer and source, and no build
  section, properties or profiles. It carried the path of the library the
  tests load (`../../target/debug`), the Surefire `argLine` and the
  enforcer's rules.
- The hint of a mask or of an enumeration value refused in JSON or XML now
  names the Cosmian profile too, and every hint that names the profile
  names it once, in Java: `ClientOptions.profile(Profile.find(product,
  version))` and `Profile.find("Cosmian KMS", "5.30.0")`. The hints that
  suggest a setting or a profile leave it out when the connection has it
  already, or is in TTLV, where it changes nothing.
- The hint of a server that does not know a value of an enumeration
  (*Unknown Enumeration*) on a connection in TTLV says to check the values
  given, instead of naming the settings of names in JSON and XML (from the
  C library).
- The pom's project, developer and source say
  `https://github.com/NeverWe1come/KMIPKit`, the repository's new name; the
  guide clones from there.
- The Javadoc of `ClientOptions.timeout` and `connectTimeout`, and the
  guide (docs/java/settings.md, "Timeouts"), say which wait each bounds and
  which wins: `connectTimeout` opening the connection, to each address of
  the host; `timeout` the TLS handshake and each read and write after it,
  and opening the connection when `connectTimeout` is not set.
- The guide: installing from the files of a release (the jar into the
  local Maven repository, the native library from the archive of a C
  release; docs/java/install.md), the first pages show a known server's
  profile, and troubleshooting has a version a profile was not prepared
  for (checked by `GuideTest`). The Javadoc of the package starts with a
  shortcut.
- `Item.toString()` names the value of an enumeration (`State=Pre-Active`,
  a vendor's value in hexadecimal) and the bits of a mask
  (`Cryptographic Usage Mask=Encrypt | Decrypt`); it printed their numbers.
- The examples take the server's profile from `KMIP_PROFILE`, all of them;
  `Certificate.java` sends Cosmian's subject structure when it names
  Cosmian KMS (`KMIP_VENDOR` is gone). `Common.retire` and `KeyLifecycle`
  use `client.retire`.
- A hint names `CosmianCertificateAttributes.item()` and `client.retire`
  where the C library names its functions.
- `Kmip.objectKeyBytes` on an object with no key in bytes says which it is and what to
  read instead (the C library's change): a Certificate, a Certificate
  Request or an Opaque Object (whose bytes are their *Certificate Value*,
  *Certificate Request Value* or *Opaque Data Value*, the hint says), a
  wrapped key, a key in a transparent format or a credential. Still an
  invalid argument.
- The messages of OpenSSL's errors leave out the file and line of
  OpenSSL's source (`../ssl/statem/statem_clnt.c:2124`), and a failed
  handshake no longer says `the handshake failed: ` twice (the Rust
  library's change); the troubleshooting page shows the new text.

### Fixed

- The hint of attributes the library could not read named a C assignment
  and a C field: it says `ClientOptions.unreadableAttributes(UnreadableAttributes.KEEP)`
  and the response's `unreadAttributes()`. Every hint is now checked for
  names of C or Rust left in it, and for Java names that do not exist
  (`HintNamesTest`, over every hint of the library); the hint of too many
  items says `LocateRequest.maximumItems` and `LocateRequest.offsetItems`.
- The guide said an active key cannot be destroyed. KMIP destroys an object
  only when it is Pre-Active or Deactivated (2.1 §6.1.15), so the examples
  revoke first, but whether a server enforces it is the server's: Cosmian
  KMS 5.30.0 does (it refuses with *Wrong Key Lifecycle State*); a key it
  destroyed in the trial had been re-keyed, and its Re-Key leaves the old
  key Deactivated.
- `Client.sendRaw` gives every attribute of the payload. With
  `UnreadableAttributes.KEEP` in the call, the connection or its profile,
  it left out the attributes a typed response would set apart, although it
  says it gives the payload as the server sent it.
- Hints (found by an independent evaluation against Cosmian KMS 5.30.0):
  a mask of one bit refused by name in JSON or XML (`Encrypt`) now has the
  hint a mask of several bits had; *Permission Denied* names the object's
  state besides the client's identity (Cosmian denies a *Get* of a
  Deactivated key, and gives it with *Export*); *Wrong Key Lifecycle State*
  has a hint, which says what each state allows and names revoke and
  retire; Cosmian's refusal of a *Certify* subject names its *Certificate
  Attributes* structure, and the profile when the connection has none.
- `Client.connect`, `Client.over`, `Client.setTrace`, `Pool.open` and
  `AsyncPool.open` no longer leave their trace or transport registered when
  they fail with an `Error` (an `UnsatisfiedLinkError` from a library that
  cannot be used), not only with a `RuntimeException` (external audit:
  JAVA-01).
- A `Transport` whose `exchange` returns null fails that exchange with
  the message `Transport.exchange returned null`, instead of the library's
  generic "the transport gave no response" (JAVA-02).
- `Batch.sendAsync` on a closed `AsyncPool` leaves the batch with its
  requests, as the library does, instead of forgetting the receipts of
  requests still in the batch (JAVA-02).
- A function the loaded library lacks throws a new
  `UnsupportedOperationException` at each call, with the stack trace of
  that call, instead of one shared instance (JAVA-02).
- The `byte[]` a `Transport` is handed, which holds the whole request
  message, is filled with zeros as soon as `exchange` returns or throws
  (SEC-02).
- The tests delete the directories they make in the system's temporary
  directory (the guide's and the examples' classes, the test server's
  certificates).
