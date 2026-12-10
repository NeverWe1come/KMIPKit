# Changelog: the Rust crate `kmipkit`

All notable changes to the crate `kmipkit` (`crates/kmipkit`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the crate adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `Cargo.toml`; the tag `rust-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

## [Unreleased]

The first release, not yet made. What it has:

### Added

- A client of KMIP 2.0, 2.1 and 3.0 (3.0 as in the OASIS draft): it agrees
  with the server on the newest version both speak, or speaks the one it is
  given.
- Every operation of the specification: the 64 a client sends, each with a
  request and a response type and a fluent call (`client.create_aes_key(256)
  .name("k").send()`), batches, and answering the 5 a server can send.
- TTLV, JSON and XML; over TLS (OpenSSL: TLS 1.2 and 1.3, mutual TLS, PEM
  and PKCS#12) or HTTPS.
- A blocking client, and an asynchronous one on tokio (feature `tokio`).
- Reconnection, retries of requests that only read, pools of connections.
- Errors with a numbered kind and a hint; validating and previewing a
  request before it is sent; traces without secrets.
- Secrets erased from memory when dropped (`zeroize`).
- Vendor extensions as tables per vendor (Cosmian KMS).
- Every decision of the client is a setting with a default
  (`docs/configuration.md`).
- Server profiles (`kmipkit::profiles`, `ClientBuilder::profile`): the
  settings one product at one version needs, each with why, generated from
  `profiles/<product>/`; the first is `profiles::cosmian_kms("5.30.0")`. An
  unknown version is an error that names the known ones
  (`docs/profiles.md`, decision 0022).
- Settings of a call and of a batch, before those of the connection, before
  those of the profile: `Call` and `Batch` have `.mask_names(..)`,
  `.enumeration_names(..)`, `.settings(Settings)`..., and `CallOptions`
  carries them for `send_with`, `send_raw`, `validate_request` and
  `preview_request`.
- `Client::set_settings` and `Client::settings` (and the asynchronous
  ones): change or read the settings of a client already connected; a call
  still comes first, and a client lent by a pool gets the pool's settings
  back when it returns.
- A setting for every form the KMIP Profiles allow two of in JSON and XML:
  `TagNames`, `MaskNames`, `JsonNumbers`, `JsonDateTimes`, `StructureTypes`,
  `XmlNamespace` (with `EnumerationNames` and `ExtensionNames`); and for
  what was always on: `TextReading` (names that differ in underscores,
  short hexadecimal numbers) and `Negotiation` (an unreadable answer to
  *Discover Versions*). `Settings` holds them as values, and
  `Settings::naming` makes a `codec::Naming` of them.
- `Transport::exchange_naming` and `AsyncTransport::exchange_naming`, which
  write and read one exchange in other forms; `ListenerConfig::naming`.
- The hint of a refusal that sounds like a server that does not read a form
  names the setting and the profiles.
- The example `profiles.rs`: two servers, one with the profile of Cosmian
  KMS 5.30.0, the same code for both, and a call with a setting of its own.
- `Client::send_raw`: sends a request built by hand and gives the payload of
  the response as the server sent it, a *Response Payload* `Ttlv`, unread.
  No setting takes anything out of it or rewrites it:
  `UnreadableAttributes::Keep` does not apply to it. What C, Java, Python
  and Go had as `kmip_send_raw`, `sendRaw`, `send_raw` and `SendRaw`.
- `Error::DecodeText { encoding, error }`: a response that arrived whole in
  JSON or XML and is not KMIP in that encoding (kind `InvalidResponse`).
- `transport::Error::DecodeText { encoding, error }`: the same failure, as a
  transport used on its own reports it.
- `aio::Client::send_raw`: the raw send of the asynchronous client, with the
  same guarantee as `Client::send_raw` (the payload as the server sent it;
  only the encoding is read; `UnreadableAttributes::Keep` never applies).
- `Listener::close` and `Listener::is_closed`: closing interrupts an
  `accept` that waits, in any thread, within a few milliseconds, and it and
  every later `accept` fail with the new `transport::Error::ListenerClosed`
  (kind `ErrorKind::ListenerClosed`, number 13, nothing sent; hint "stop
  accepting"). The listener looks every 10 ms, with no `unsafe`.
- `listener::DEFAULT_ACCEPT_TIMEOUT`, 5 minutes: the default of
  `ListenerConfig::accept_timeout`.
- `keep_unread_answer(bytes)` on `ClientBuilder`, `Call`, `Batch` and
  `CallOptions`, and `Settings::keep_unread_answer`: keeps the start of an
  answer that arrived whole and cannot be read (TTLV that is not valid,
  JSON or XML that is not KMIP) in the error, up to the limit and never
  more than 1 MiB (`UnreadAnswer::MAX`). Off by default; no profile sets
  it; it holds for the agreement on the version and the raw send too
  (decision 0024).
- `Error::unread_answer()` and `client::UnreadAnswer` (also
  `transport::UnreadAnswer`): `bytes()`, `length()`, `is_truncated()`,
  `encoding()` and `text()`, a `Secret<String>` with TTLV in hexadecimal
  and a last line `[truncated: n of m bytes kept]`. It can hold secrets:
  erased when dropped, never in the error's `Display` or `Debug`, its hint
  or a trace. `UnreadAnswer::new` is for a transport of a program's own.
- `client::Sent`: how a refused request was written (the encoding, the
  settings in effect for the call, the profile), in the new field `sent` of
  `Error::Server`. The hint of a refusal fits it: on a TTLV connection, or
  with masks already numbers, a refusal is not blamed on the names of JSON
  and XML. A refusal with *Unknown Enumeration* says to check the values
  given (a value KMIP does not define is sent as it is).
- `Transport::encoding` and `AsyncTransport::encoding` (default `None`):
  the encoding a transport carries, which `Client::over` keeps for the
  hints. The library's TLS and HTTPS transports say theirs.
- `impl Display for ProtocolVersion`: `2.1`.
- `vendors::cosmian::CertificateAttributes`: the subject and issuer of
  *Certify* for Cosmian KMS, its 24 fields by name, written whole as the
  server requires (`to_ttlv()`, `From<CertificateAttributes> for Ttlv`).
  The examples `certificate.rs` and the interop tests use it.
- The quickstart example reads `KMIP_PROFILE` ("Cosmian KMS 5.30.0") and
  connects with that profile; the first pages of the guide show a known
  server's profile.
- `ManagedObject::object_type_of(Tag)`: the *Object Type* of the object a
  tag names (`Tag::SymmetricKey` is `ObjectType::SymmetricKey`): what
  `ManagedObject::object_type` says, for an object that is still an item.
  The C ABI's `kmip_item_object_type` uses it, so that every binding's
  `register(object)` fills the type as Rust's does.
- `docs/shortcuts.md`: every shortcut of the client, what each fills, and
  how it is written in C, Java, Python and Go (decision 0028).
- The fake server of the tests, and so `kmipkit-test-server`, which the
  tests of every binding run against, carries out *Register*, *Locate*,
  *Activate*, *Revoke*, *Add*, *Set*, *Modify* and *Delete Attribute*,
  *Encrypt* and *Decrypt* besides *Create*, *Get*, *Get Attributes* and
  *Destroy*: objects in memory with their attributes and state, and a
  XOR with the key for a cipher ([docs/testing.md](../../docs/testing.md#the-fake-server)).
  *Get Attributes* and *Delete Attribute* find an attribute by a tag, or a
  *Vendor Attribute* by the vendor and name of an
  `AttributeReference::Vendor`.
  Test code only: nothing of the crate changes.
- `client.retire(id, reason)` (and on the asynchronous client): *Get
  Attributes* of the object's *State*, *Revoke* only if it is Active, then
  *Destroy*; `.state(..)` saves the first request. A convenience over
  standard operations, not an operation of KMIP (docs/shortcuts.md).
- `ClientBuilder::connect_retry(Retry)`: how many more times connecting is
  tried when the first connection cannot be opened (nothing listens, the
  TLS handshake fails, the connection is lost while the version is
  agreed), with each attempt in the trace (`Event::Retrying`). Default
  `Retry::never()`: one attempt, as before.
- Constructors for the structures programs build:
  `CryptographicParameters::new()` with a method per field,
  `RevocationReason::new(code).message(..)`,
  `CryptographicDomainParameters::curve(..)` and `::qlength(..)`,
  `KeyBlock::new(format, material)`, `KeyBlock::opaque(bytes)` with
  `.cryptographic_algorithm(..)` and `.cryptographic_length(..)`,
  `SecretData::new(type, key_block)`, `Certificate::new(type, value)`.
- `impl From<vendors::cosmian::CertificateAttributes> for Attribute`, and
  `impl From<Ttlv> for Attribute` (an attribute of a vendor).
- docs/rust.md: installing from the `.crate` file of a release.
- `ClientBuilder::exchange_timeout` and `TlsConfig::exchange_timeout`: the
  longest a whole exchange may take, writing the request and reading the
  whole response; off by default. Without it, each read and write waits at
  most `timeout`, and a server that answers a few bytes at a time can make
  one call last much longer. Blocking and asynchronous, TLS and HTTPS.
- `s2c::respond_with(handler, request, now, &Limits)` and
  `Responder::limits()` (default `Limits::default()`): `s2c::serve`, and so
  `Client::serve` and the connections of a `Listener`, read each request of
  the server within the limits the connection was made with.
- `IdentifierCheck` and `.identifier_check(..)` on the builder, a call, a
  batch, `CallOptions` and `Settings`; `Error::IdentifierMismatch
  { requested, answered }`, of kind `InvalidResponse`. The response to an
  operation on one object (*Get*, *Activate*, *Destroy*, *Encrypt*...) must
  name the object its request named, as KMIP says; in a batch, a request
  by the *ID Placeholder* must be answered about an object an earlier
  request was. On by default (`Match`); `Off` does not compare. Nothing
  changes on the wire (decision 0029).
- `Pool::validate_request` and `Pool::preview_request`, and the same on
  `aio::Pool` (not `async`): a request checked and described in the
  version the pool speaks, with no connection opened or waited for.
- `s2c::Handler::on_message(version)`, with a default that does nothing:
  told the version of each request message before its requests are
  answered.

### Changed

- **Breaking.** `Secret<T>` no longer implements `DerefMut`: a secret is
  read through `Deref`, and changed by making a new one.
  Through `&mut`, a `Vec` inside could grow and leave a copy of the secret
  behind that nothing erases. `Secret::from([u8; N])` now erases the array
  it is given after copying it (the caller's own copies are still theirs).
- After an error that leaves the connection as it was (`Configuration`,
  `Encoding`, `DecodeText`), the client keeps it; after any other, it drops
  it as before. A client made with `Client::over` drops a broken transport
  too, and every later call fails at once with `transport::Error::Io`
  (kind `NotConnected`, nothing sent) and a hint to connect with
  `Client::builder`, instead of writing on a connection in an unknown state.
- JSON and XML: a `name` beside a `tag` (JSON) or an element name beside
  its `tag` attribute (XML) must agree with it. A known tag must carry its
  own name; a name KMIP or a vendor's table knows must belong to the tag; an
  unknown tag may carry any name, as the KMIP Profiles' own example of an
  extension does (`{"tag":"0x54FFFF","name":"SomeExtension"}`). Before, the
  name was not looked at.
- Date-times in JSON and XML follow XSD 1.0 for years before 1: there is no
  year `0000` (it is refused), and `-0001` is the year before `0001`. Time
  zone offsets above `+14:00` or below `-14:00` are refused. Before, `0000`
  was read and offsets up to `±23:59` were.
- Errors no longer quote values of more than 24 characters, nor any
  *Byte String* or *Big Integer* value, nor names of more than 64
  characters: they say how long the text is and where it is wrong. A key in
  a malformed message no longer reaches an error, a log or a trace.
- JSON is read without serde_json's limit of 128 levels: the nesting is
  measured first, outside strings, against `Limits::max_depth`, and a
  document within it is read whole however deep (`max_depth` above 64
  works). `Limits::max_depth` documents that the decoders recurse, so the
  stack bounds what it may be set to.
- The asynchronous transports give `connect_timeout` to finding the
  addresses of the host and to each address in turn, as the blocking ones
  do; before, one budget covered all of them.
- The bodies of HTTP responses and requests, and JSON and XML documents
  read from a stream, are erased when dropped, also when reading fails or
  is cancelled; growing them leaves no copy behind.
- **Breaking.** `Error::Server` has a fourth field, `sent`: a pattern
  names its fields with `..`.
- The hint of an attribute that cannot be read (`UnreadableAttributes`)
  and of an answer that is not KMIP name the profiles too: a known server's
  profile sets what it needs.
- The docs: an active key is revoked before it is destroyed because KMIP
  says so (2.1 §6.1.15), though a server may not enforce it (Cosmian KMS
  5.30.0 does: it refuses with *Wrong Key Lifecycle State*; a key it
  destroyed in the trial had been re-keyed, and its Re-Key leaves the old
  key Deactivated); which timeout bounds what, and that the builder's
  counts over `TlsConfig`'s (docs/connections.md#timeouts).
- **Breaking.** `Error::Decode(DecodeError)` is `Error::Decode { error,
  answer }`, and `Error::DecodeText` and `transport::Error::DecodeText`
  have an `answer: Option<UnreadAnswer>` (`None` unless kept). A
  `transport::Error::DecodeText` of the library's transports carries the
  start of the answer (up to 1 MiB), which a client erases unless told to
  keep it; one of a listener or of `Client::serve` carries none.
- The hints of `Error::Decode` and `Error::DecodeText` name
  `.keep_unread_answer(bytes)` and `Error::unread_answer`, and say that the
  answer can hold secrets.
- The hint of `Error::DecodeText` (a JSON or XML answer that is not KMIP)
  says what to do: the profile of a server that writes names of its own
  (`ClientBuilder::profile`, naming the profiles the library has), and
  `Client::send_raw` on a connection in TTLV to see what the server
  answered, since a raw send in the same encoding cannot read it either. It
  no longer says that a trace shows the message: a trace has only the
  failure for a message that does not give a tree.
- The hint of `Error::Decode` (an answer that is not TTLV that can be
  read) says to check the port and the encoding, instead of saying that a
  trace shows the message: a trace has no message for bytes that are not
  one. `Error::InvalidResponse` keeps its hint.
- Masks are written by the names of their bits in JSON, as in XML and in
  every test case of KMIP (`"Encrypt|Decrypt"`); they were numbers.
  `MaskNames::Number`, or the profile of Cosmian KMS, writes numbers.
- `Client::send_with`, `validate_request` and `preview_request` (and the
  asynchronous ones) take a `&CallOptions` instead of an indicator and a
  list of extensions.
- `codec::Naming` has a field for each form; it is `#[non_exhaustive]`
  (below): it is made with `Naming::default()` and changed field by field.
- A JSON or XML response that cannot be read is `Error::DecodeText`, with
  the other responses that cannot be read, and its text reads `the response
  is not valid KMIP JSON: ...`; it was
  `Error::Transport(transport::Error::Encoding(_))`, `not a KMIP message:
  ...`, as if the exchange had failed. `From<transport::Error> for Error`
  makes the one of the other, so `?` on a transport's error gives it.
- `transport::Error::Encoding` is only a message that cannot be written in
  JSON or XML (XML cannot hold control characters), and its kind is
  `InvalidRequest`: nothing was sent. It was `InvalidResponse`. Its text
  reads `cannot write the message: ...`.
- A JSON or XML message larger than `Limits::max_message_size` on a TLS
  stream is `transport::Error::Framing` (`DecodeErrorKind::TooLarge`), as a
  TTLV one is; it was `transport::Error::Encoding`.
- **Breaking.** `ListenerConfig::accept_timeout` is 5 minutes by default
  (`listener::DEFAULT_ACCEPT_TIMEOUT`); it was `None`, waiting for as long
  as it takes. `.accept_timeout(None)` restores that. A loop that serves
  treats `listener::is_accept_timeout(&error)` as "accept again" (its hint
  says so); the examples, the guide and the tests do.
- **Breaking.** `#[non_exhaustive]` on the public enumerations and structs
  that will grow: `transport::Error`, `protocol::Error`,
  `ttlv::{EncodeError, DecodeError, DecodeErrorKind, Value}`,
  `ttlv::Limits`, `codec::{Naming, Error}`, `Version`, the generated
  enumerations of the specification and `Tag`, `s2c::{End, Refusal, Reply}`,
  `client::{Connection, EphemeralSetting}`, `transport::{TlsVersion,
  Encoding}`, the settings enums (`TagNames` ... `Negotiation`),
  `protocol::{Credential, Identifier, ManagedObject, KeyMaterial,
  Attribute, AdjustmentValue, Data, LeaseTime}` and `profiles::{Note,
  Entry, Table}`. A `match` outside the crate needs a `_` arm; `Limits` and
  `Naming` are built from `default()` and changed field by field;
  `codec::Error` is built with `codec::Error::new(path, message)`.
  Which types were left exhaustive and why is in docs/rust/stability.md.
- Installing: the repository's Git history is in SHA-1 now (it was in
  SHA-256), and cargo takes the crate as a `git` dependency,
  `kmipkit = { git = "https://github.com/NeverWe1come/KMIPKit" }`,
  besides a clone by path (docs/rust.md). Every commit has a new name.
- **Breaking.** `WithAttributes::extension_attribute` is gone:
  `.attribute(..)` takes `impl Into<Attribute>`, so a vendor's attribute
  is given as any other (`.attribute(subject)`), with the name every
  binding has. `create_key_pair`'s `private_key_attribute` and
  `public_key_attribute` take `impl Into<Attribute>` too.
- `Enumerated` prints with `{:?}` as the value it holds: `PreActive`, not
  `Known(PreActive)`; a value the library does not know as
  `Unknown(0x80000001)`.
- The examples take the server's profile from `KMIP_PROFILE`, all of them;
  `certificate.rs` sends Cosmian's subject structure when it names Cosmian
  KMS. `KMIP_VENDOR` is gone. `common::retire` and `key_lifecycle.rs` use
  `client.retire`.
- The text of an OpenSSL error (a TLS handshake, a read or a write on a
  TLS connection, a certificate, key or PKCS#12 archive that cannot be
  used) leaves out the file and line of OpenSSL's source each error was
  raised at (`../ssl/statem/statem_clnt.c:2124`): each error is written as
  OpenSSL's `ERR_error_string` writes it, with the data it carries. A failed
  handshake reads `TLS handshake failed: error:0A000086:...:certificate
  verify failed: self-signed certificate in certificate chain`, without the
  `the handshake failed: ` the `openssl` crate adds; the asynchronous
  transport adds why the certificate was not accepted too, as the
  synchronous one does. The `io::Error` inside `transport::Error::Io` of a
  failed read or write on a TLS connection holds that text, no longer the
  `openssl::ssl::Error` (its kind is the same).
- A response about another object than its request named now fails
  (`Error::IdentifierMismatch`) where it was read as the answer: the
  default of the new `identifier_check`. A server that follows KMIP is not
  affected.

### Fixed

- `Client::set_settings` (and the asynchronous one): what it changes of how
  JSON and XML are written now applies to every call after it, also one
  that says nothing of its own and the connections opened again; before,
  only a call with a setting of its own used it.
- `Item::decode` of a structure whose tag the version does not have fails
  with `Error::NotInVersion` naming that structure, as `Item::encode` does;
  before, it named its first field (`Constraint` for a *Constraints* of KMIP
  2.0). The C ABI reads what C gives it this way, so C and the bindings
  now say what Rust says.
- Hints (found by an independent evaluation against Cosmian KMS 5.30.0):
  a mask of one bit refused by name in JSON or XML (`Encrypt`) now has the
  hint a mask of several bits had; *Permission Denied* names the object's
  state besides the client's identity (Cosmian denies a *Get* of a
  Deactivated key, and gives it with *Export*); *Wrong Key Lifecycle State*
  has a hint, which says what each state allows and names revoke and
  retire; Cosmian's refusal of a *Certify* subject names its *Certificate
  Attributes* structure, and the profile when the connection has none.
- A cancelled asynchronous call (a timeout, `select!`) no longer leaves its
  answer for the next call to read: the transport is taken out of the
  client for the exchange, so dropping the call drops the connection, and
  the next call opens another.
- `Client::add_vendor` (and the asynchronous one) after `connect`: the
  vendor's names now reach the transport for JSON and XML, as a vendor
  given to the builder does.
- A pool no longer loses a slot when opening a connection panics (in a
  trace, for example): the slot is given back.
- A JSON message nested exactly as deep as `Limits` allows, ending in an
  empty structure, is read; before, serde_json refused it at 128 levels.
- `TTLV` encoding checks every length against `u32::MAX` and adds without
  overflow before reserving memory.
- HTTP responses: trailers count against the limits; each chunk must end
  with an empty line; `Content-Length` headers that disagree, and a
  `Content-Length` with a `Transfer-Encoding`, are refused (RFC 9112
  §6.3); interim answers (`1xx` but `101`) are skipped, up to 10. Requests
  write an IPv6 host between brackets and refuse a host with control
  characters or white space.
- XML on a stream: a CDATA section is read up to its `]]>`, and a
  `<!DOCTYPE ...>`, with an internal subset, is read whole, so the end of the
  document is found where it is (the decoder still refuses a DOCTYPE).
  White space before a document (the line break after the previous one) is
  not part of it.
- The listener reads the media type of a `Content-Type` without regard to
  case and parameters (`Application/JSON; charset=utf-8`), as HTTP says.
