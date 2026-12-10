# Changelog: the Go module

All notable changes to the Go module `github.com/NeverWe1come/KMIPKit/bindings/go` are written here. The format is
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
- The shortcuts of the Rust client, with Rust's names and defaults
  ([decision 0028](../../docs/decisions/0028-shortcuts-in-every-binding.md),
  [docs/go/shortcuts.md](../../docs/go/shortcuts.md)): a constructor of
  the request for each of the 24 starts every binding has
  (`NewCreateRequest`, `NewSymmetricKeyRequest`, `NewAESKeyRequest`,
  `NewCreateKeyPairRequest`, `NewRegisterRequest`, `NewLocateRequest`,
  `NewGetRequest`, `NewGetAttributesRequest`, `NewActivateRequest`,
  `NewRevokeRequest`, `NewDestroyRequest`, `NewAddAttributeRequest`,
  `NewSetAttributeRequest`, `NewModifyAttributeRequest`,
  `NewDeleteAttributeRequest`, `NewReKeyRequest`,
  `NewReKeyKeyPairRequest`, `NewCertifyRequest`, `NewEncryptRequest`,
  `NewDecryptRequest`, `NewSignRequest`, `NewSignatureVerifyRequest`,
  `NewMACRequest`, `NewMACVerifyRequest`), refined with typed options
  (`WithName`, `WithAttribute`, `WithUsage`, `WithKeyPairUsage`,
  `WithPrivateKeyAttribute`, `WithPublicKeyAttribute`, `WithMaximumItems`,
  `WithOffsetItems`, `WithKeyFormat`, `WithKeyWrapType`,
  `WithKeyCompression`, `WithWrapping`, `WithAttributeReference`,
  `WithCompromisedAt`, `WithReplacing`, `WithParameters`, `WithIV`,
  `WithAdditionalData`, `WithTag`, `WithFirstPart`, `WithNextPart`,
  `WithLastPart`; one interface of options per request, so that an option
  given to a request it does not refine does not compile); and the methods
  `CreateAESKey` and `CreateSymmetricKey` of `Client`, `Pool` and
  `AsyncPool`. The examples and the guide use them.
- `AttributeReference`, what `NewDeleteAttributeRequest(id, attribute)`
  and `WithAttributeReference(attribute)` take: a `Tag`, or an `*Item`
  that is the *Attribute Reference* itself, sent as it is. A vendor's
  attribute named by its vendor and name (Rust's
  `AttributeReference::Vendor`) is asked for and deleted with the
  shortcuts, as in Rust and Python
  ([docs/go/vendors.md](../../docs/go/vendors.md#vendor-attributes-by-vendor-and-name)).
  A number written without a type is no longer taken there:
  `kmipkit.Tag(0x540001)`.
- `Pool.ValidateRequest(request, options)` and `Pool.PreviewRequest(request,
  options)`: those of `Client` and `AsyncPool`, on a connection the pool
  takes for the check and gives back; nothing is sent.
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
  `ProfileNote`, `Settings`, `Negotiation`); `Settings`, the twelve settings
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
- Typed structures, as the Rust API has them, each with an `Item()` that is
  the `*Item` a request takes (written by the C library, in the order of
  the specification): `Name(value)` for Add and Modify Attribute (the
  structure of KMIP 2.x, sent as the connection's version writes it);
  `RevocationReason`; `CryptographicParameters` (every field, those of
  KMIP 3.0 included); `CryptographicDomainParameters`; `KeyBlock` with
  `SymmetricKey`, `PrivateKey`, `PublicKey`, `SecretData` and
  `Certificate` for Register. `Item()` is nil when a field the structure
  needs is left out, and the request then refuses it as required.
- `CosmianCertificateAttributes`: Cosmian KMS's *Certificate Attributes*,
  its 24 fields (`SubjectCN` ... `IssuerDNQualifier`), with `Item()`
  writing every one of them under the vendor's tag, as Certify on that
  server needs. `examples/certificate` uses it.
- `Item.AsProtocolVersion()` and `DiscoverVersionsResponse.Versions()`:
  the versions a server lists, as `Version`, whose `String()` is `2.1`
  (and `1.4` for a version the library does not speak).
- `client.Retire(ctx, id, reason, options...)`, `Pool.Retire` and
  `AsyncPool.Retire`, with `WithState` (a `RetireOption`): Rust's
  `client.retire`, over `kmip_retire` and `kmip_async_retire`. A method,
  as it sends several requests.
- `Options.ConnectRetry`: Rust's `ClientBuilder::connect_retry`.
- A getter for every optional field of a request or response that is a
  pointer to a value (`QueryResponse.GetVendorIdentification()`): the
  value, or its zero value when it is absent, as protobuf's getters.
- `Options.ExchangeTimeout`: the longest a whole exchange may take,
  writing the request and reading its whole response (Rust's
  `ClientBuilder::exchange_timeout`). 0, the default, or negative: no bound
  beyond `Timeout` for each read and write. When it passes, the call fails
  with `StatusTimeout`, and is sent again as `Retry` says.
- `IdentifierCheck`, with `IdentifierCheckMatch` (the default) and
  `IdentifierCheckOff`, a field of `Options`, `CallOptions`, `Batch` and
  `Settings` (`client.SetSettings`, `client.Settings`): a response to an
  operation on one object (Get, Activate, Revoke, Destroy, Encrypt,
  Decrypt, Sign, Get Attributes...) must name the object its request
  named, as KMIP says, or the call fails with `StatusInvalidResponse`,
  with a message that names both identifiers and a hint that names the
  setting. In a batch, a request by ID placeholder must be answered with
  an identifier an earlier item returned. Nothing changes on the wire;
  `IdentifierCheckOff` stops the comparison, for a server that writes
  identifiers in a form of its own. No profile sets it.

### Changed

- `client.AddVendor(vendor)` also gives the product's names in JSON and
  XML: from then on every exchange writes and reads them as the product
  does, as a vendor of `Options.Vendors` does from the start (the C
  library's change). It only checked requests against the product's
  version.
- `ValidateRequest` and `PreviewRequest` of an `AsyncPool` need no
  connection of the pool (the C library's change): they no longer wait
  while every connection is in use.
- A client over a transport of the program's own (`ClientOver`) closes the
  transport as soon as an exchange fails (its `Close`, if it is an
  `io.Closer`, is called then, not only when the client is closed), and
  every later call fails with `StatusConnection` without sending anything
  (the C library's change): a late answer must not be read as the answer
  to the next request. Make a new client over a new transport then.
- A request of an `AsyncPool` that the library loses (a panic inside it)
  arrives on its channel with `StatusInternal`; it never arrived (the C
  library's change).
- A panic of the native library (a defect) no longer ends the process
  (the C library's change): a call returns an `*Error` of kind
  `StatusInternal`, and a getter of the library returns an empty value
  (docs/go/safety.md).
- `Listen` refuses half an identity (`CertificateFile` without `KeyFile`,
  `CertificatePEM` without `KeyPEM`) with `StatusInvalidArgument`, as
  `Connect` does (the C library's change); before, it was left out in
  silence.
- `Attributes.AddName(name, 0)` keeps the type it is written with,
  `NameTypeUninterpretedTextString`, as `WithName` does: the two lists are
  now equal as Go values (`reflect.DeepEqual`), as their messages already
  were.
- **Breaking.** Renamed, with no alias kept (every doc, example and test
  follows):
  - the item constructors `TextString` → `Text` and `ByteString` → `Bytes`
    (the `ItemType` constants keep the type's name: `ItemTypeTextString`);
  - the operations whose name in the specification has an initialism, as
    Go writes initialisms: the methods of `Client`, `Pool` and `AsyncPool`
    `Mac` → `MAC`, `MacVerify` → `MACVerify`, `Pkcs11` → `PKCS11`,
    `RngRetrieve` → `RNGRetrieve`, `RngSeed` → `RNGSeed`, and their types
    `MacRequest`/`MacResponse` → `MACRequest`/`MACResponse`,
    `MacVerifyRequest`/`MacVerifyResponse` →
    `MACVerifyRequest`/`MACVerifyResponse`, `Pkcs11Request`/`Pkcs11Response`
    → `PKCS11Request`/`PKCS11Response`,
    `RngRetrieveRequest`/`RngRetrieveResponse` →
    `RNGRetrieveRequest`/`RNGRetrieveResponse`,
    `RngSeedRequest`/`RngSeedResponse` → `RNGSeedRequest`/`RNGSeedResponse`;
  - the fields named after a tag keep the capitals of the tag's name:
    `IvCounterNonce` → `IVCounterNonce` (of `EncryptRequest`,
    `EncryptResponse`, `DecryptRequest`), `MacData` → `MACData` (of
    `MACResponse`, `MACVerifyRequest`), `RngParameters` → `RNGParameters`
    (of `QueryResponse`).
- The hints name settings as Go writes them: `Options.MaskNames` or
  `CallOptions.MaskNames` set to `MaskNamesNumber` (it said `MaskNames =
  MaskNamesNumber` in `Options` or `CallOptions`),
  `Options.UnreadableAttributes = UnreadableAttributesKeep`,
  `Options.CertificateFile` and `Options.KeyFile`, and a field by its
  structure (`LocateRequest.MaximumItems`,
  `ResponseInfo.UnreadAttributes`). A test translates every hint of the
  library (`crates/kmipkit-ffi/tests/hints.txt`) and fails if a name of C
  or Rust is left, or a name that the package does not export.
- The hint of a server that does not know a value of an enumeration
  (`ResultReasonUnknownEnumeration`) says that the library sends values
  KMIP does not define as they are; the hints of an unreadable attribute
  and of an invalid response name the profile to use. Tests: a value no
  version defines is sent as given; a Create without `ObjectType` is
  refused before it is sent; a Get without an identifier is valid (the ID
  Placeholder, KMIP 2.1 Table 220).
- `Options.Timeout` and `Options.ConnectTimeout` say what each bounds: the
  connect timeout the TCP connection only, to each address of the host;
  the timeout each read and write after it, the TLS handshake's too
  (docs/go/settings.md, "Which timeout applies where").
- The guide: the first pages show a server's profile when the server is
  known (Cosmian KMS); an active key is revoked before it is
  destroyed, as KMIP says (2.1 §6.1.15), though a server may not enforce
  it: Cosmian KMS 5.30.0 does (it refuses with *Wrong Key Lifecycle
  State*); a key it destroyed in the trial had been re-keyed, and its
  Re-Key leaves the old key Deactivated; installing the
  native library from the archive of a release, once there is one, with
  `PKG_CONFIG_PATH` and an rpath or `LD_LIBRARY_PATH` (docs/go/install.md).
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
- **Breaking.** `Listener.Close()` interrupts an `Accept()` that waits, in
  any goroutine, within a few milliseconds (it fails with
  `StatusListenerClosed`), then waits for it and releases the port; it
  used to wait until a server connected or the accept timeout passed.
  `Accept()` on a closed listener fails with `StatusListenerClosed`; it
  failed with `StatusInvalidArgument`.
- **Breaking.** `ListenerOptions.AcceptTimeout`: 0, the default, is now 5
  minutes; negative waits for as long as it takes (it was 0 or negative). A
  `StatusTimeout` from `Accept()` is "accept again"; the examples and the
  guide do so.
- The responses, buffers, retries, vendors (each of a list), transports
  and handlers the module gives the library have their `size` set, as the
  C ABI now requires.
- Installing: the repository's Git history is in SHA-1 now (it was in
  SHA-256), and Go 1.24 fetches the module from Git itself too
  (`GOPROXY=direct`, `GOPRIVATE`), not only through the proxy
  (docs/go/install.md).
- **Breaking.** The module path is `github.com/NeverWe1come/KMIPKit/bindings/go`
  (it was `github.com/NeverWe1come/KMIPKit-Final/bindings/go`): the
  repository is named KMIPKit. A program changes its imports and its
  `go.mod`.
- The examples take the server's profile from `KMIP_PROFILE`, all of them
  (`common.Options`); `certificate` sends Cosmian's subject structure when
  it names Cosmian KMS (`KMIP_VENDOR` is gone). `common.Retire` and
  `key_lifecycle` use `client.Retire`.
- A hint names `Attributes.Add` and `Client.Retire` where the C library
  names its functions; `kmip_response_free` is no longer shown as
  `Client.SendWith`, which was only one of its callers.
- docs/go: why `err.Error()` starts with `kmipkit: SERVER:`, how to print
  a `Secret`, which shortcuts are methods (and why `Retire` is one), and
  pkg.go.dev once a version is tagged.
- `ObjectKeyBytes` on an object with no key in bytes says which it is and what to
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

- `Client.SendRaw` gives every attribute of the payload. With
  `UnreadableAttributesKeep` in the call, the connection or its profile,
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
- `Client.AddVendor` with a product name that holds a zero byte fails
  with `StatusInvalidArgument` and says so, instead of asking the library
  for a product called "" and reporting that it does not know it
  (external audit: GO-01).
- `DecodeNaming` with a vendor name that holds a zero byte in its `Naming`
  fails with `StatusInvalidArgument`, instead of decoding as if the
  `Naming` had no vendors (NEW-07). No other function of the binding sends
  what it wrote into C memory without checking first.
- The request a `Transport` is handed is erased when `Exchange` panics
  too, not only when it returns (SEC-02).
