# Changelog: the Python package `kmipkit`

All notable changes to the Python package `kmipkit` (`bindings/python`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `pyproject.toml` and `__version__`; the tag `python-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

A wheel for one platform carries the native library inside it: a fix of
the native library that should reach those wheels is also a PATCH release
of the package (docs/releases.md).

## [Unreleased]

The first release, not yet made. Needs a `kmipkit_c` of ABI 1. What it has:

### Added

- Every operation, setting and feature of the C library through `ctypes`,
  with no dependency: typed requests and responses as data classes,
  clients, pools, the asynchronous pool (asyncio), batches, items,
  listeners.
- Loading the native library from `load_library(path)`, `KMIPKIT_LIBRARY`,
  a copy inside the package, or where the system looks; a library of
  another ABI is refused with the file and both numbers
  (`load_library(check_abi=False)` lets it in).
- `abi_version()`, `library_version()` and `__version__`.
- Server profiles and the settings where servers differ
  ([docs/profiles.md](../../docs/profiles.md)): `Profile.find(product,
  version)` (an unknown product or version is `InvalidArgument`, naming
  those the library knows) and `Options.profile`; the fields
  `tag_names`, `mask_names`, `json_numbers`, `json_date_times`,
  `structure_types`, `xml_namespace`, `text_reading` and `negotiation` of
  `Options`, with the enumerations `TagNames`, `MaskNames`, `JsonNumbers`,
  `JsonDateTimes`, `StructureTypes`, `XmlNamespace`, `TextReading` and
  `Negotiation` of `kmipkit.constants`; the same settings (but
  `negotiation`) on `Call` and on `Batch`, which come before the
  connection's, as the connection's come before its profile's.
- `Naming` has every form as a flag (`hexadecimal_tags`, `mask_numbers`,
  `hexadecimal_numbers`, `hexadecimal_date_times`, `structure_types`,
  `xml_namespace`, `strict_reading`), and `ListenerOptions.naming` says how
  a listener writes its answers and reads the requests.
- The hint of a server that refuses a form KMIP allows names the field of
  `Options` or `Call` and `Profile.find` as Python has them.
- `examples/profiles.py`: two servers, one with its profile, and one call
  with a setting of its own.
- What a profile is, as Rust has it: `Profile.all()`, and `name()`,
  `vendor()`, `entries()` (each a `ProfileEntry` with its `ProfileNote`:
  date, change, reason, standard, test), `settings()` and `negotiation()`.
- `Settings`, the settings as one value, with `or_`; `Options.with_settings`,
  `Call.with_settings` and `Batch.set_settings`.
- `Client.set_settings` and `Client.settings()`: every setting a call can
  give changes on a connected client (not only `unreadable_attributes`), for
  the calls that start after it; on a client lent by a pool, until it is
  given back.
- `AsyncPool.send_raw(request, call=None)`: the raw send as a coroutine,
  the payload as the server sent it, with the same guarantee as
  `Client.send_raw`.
- `ListenerClosed` (kind `Status.LISTENER_CLOSED`, 13): what
  `Listener.accept()` raises once the listener is closed.
- `keep_unread_answer` on `Options`, `Call`, `Batch` and `Settings`: keeps
  the start of an answer that arrives whole and cannot be read (TTLV that
  is not valid, JSON or XML that is not KMIP) in the `InvalidResponse`, up
  to that many bytes (at most `UnreadAnswer.MAX`, 1 MiB); 0 says nothing,
  negative keeps nothing. Off by default, and no profile sets it: the
  answer can hold secrets. `KmipError.unread_answer` gives it as an
  `UnreadAnswer` (`encoding`, `data`, `length`, `is_truncated`, `text`),
  which no message, hint, `str`, `repr` or trace shows. It applies to
  `send_raw`, batches, the asynchronous pool, and the agreement on the
  version with `Negotiation.ONLY_REFUSALS`.
- The names `kmip_error_*` in a hint become the attributes of `KmipError`
  (`KmipError.unread_answer`, `KmipError.correlation_value`).
- The structures built most, from named fields (`kmipkit.structures`,
  exported by `kmipkit`): `CryptographicParameters`,
  `CryptographicDomainParameters`, `RevocationReason`, `Name`, `KeyBlock`
  and the objects of *Register* (`SymmetricKey`, `PrivateKey`,
  `PublicKey`, `SecretData`, `Certificate`). Each is a frozen dataclass
  whose `to_item()` gives the `Item` a request takes, built by the C
  library (`kmip_item_cryptographic_parameters` and the others), as Rust
  builds them. The `repr` of a `KeyBlock` leaves the key material out.
- `Cosmian.CertificateAttributes` (in `kmipkit.vendors`): the 24 fields of
  Cosmian KMS's *Certificate Attributes* as keyword arguments, and
  `to_item()` (`kmip_item_cosmian_certificate_attributes`). `examples/certificate.py`
  uses it.
- `Item.protocol_version(version)` and `Item.get_protocol_version()`: a
  *Protocol Version* from a `Version`, and read as one (the
  `protocol_versions` of Discover Versions).
- `Version` is written as people write a version: `str(Version.V2_1)` and
  `f"{Version.V2_1}"` are `"2.1"` (a format of numbers, `:#x`, still
  formats the number). A version the library does not speak is a `Version`
  too: `Version(0x104)` is `V1_4`, `"1.4"`.
- The quickstart (`examples/quickstart.py`), the other examples, the
  README and the first pages of the guide say a known server's profile:
  `KMIP_PROFILE="Cosmian KMS 5.30.0"`, `Options(profile=Profile.find(...))`.
- tests/test_hints.py: every hint of the library (the golden file of the C
  library) reads in Python names, with no name of C or Rust, no name the
  package does not have and no setting `Options` does not have.
- The docs say which timeout applies to what (`timeout_ms` for the
  handshake and every read and write, `connect_timeout_ms` for opening the
  connection when set), how to install a wheel file, and that an Active
  key is revoked before it is destroyed, as KMIP says (2.1 §6.1.15), though
  a server may not enforce it: Cosmian KMS 5.30.0 does (it refuses with
  *Wrong Key Lifecycle State*); a key it destroyed in the trial had been
  re-keyed, and its Re-Key leaves the old key Deactivated.
- The shortcuts of the Rust client (docs/shortcuts.md, decision 0028), on
  `Client`, `AsyncPool` (coroutines) and `Batch` (each adds its request):
  the methods of the 22 operations Rust has a shortcut for take the
  arguments of the Rust call first, by position or by name, in its order
  (`client.encrypt(key, data)`, `client.revoke(key, reason)`,
  `client.create_key_pair(algorithm, length)`), the other fields by name
  as before; `name=` (a *Name*) where Rust has `.name`, and `usage=` (a
  *Cryptographic Usage Mask*; for a key pair, `(private, public)`) where
  it has `.usage`. Two more methods, `create_symmetric_key(algorithm,
  length)` and `create_aes_key(length)`. `register(object)` reads the
  *Object Type* from the object when `object_type` is not given, and
  `delete_attribute` and `get_attributes` take the tag of a standard
  attribute where an *Attribute Reference* goes. The arguments of the Rust
  call are required, as in Rust (`None` leaves a field out where the
  request may lack it). Each start is also a function of
  `kmipkit.operations` that returns the request without sending it, Rust's
  `.into_request()`: `operations.create_aes_key_request(256, name="k")`,
  `operations.encrypt_request(key, data)`... (24 functions), to validate,
  preview, keep or batch. Each docstring names the Rust call;
  docs/python/shortcuts.md maps every Rust call and refinement to its
  Python, and tests/test_shortcuts.py checks each against the request form
  and makes a round trip with each the test server carries out. The examples and the guide use them; the
  request form stays, in `examples/diagnostics.py` and
  docs/python/requests.md.
- `Attributes.add_usage(bits)`: the attribute *Cryptographic Usage Mask*
  (`kmip_attributes_add_usage`), Rust's `.usage(mask)`.
- The guide has the pages' topics the other languages have: in
  troubleshooting, the KMIP version (a request not in the connection's
  version, no version in common), the build that does not find OpenSSL,
  the name in the certificate and the server's refusals; in keys, key
  pairs of an elliptic curve and derived keys; in exceptions, whether
  anything was sent, whose names a hint uses and what is not an
  exception; in safety, what a server can make the library do; in
  stability, what can change and how to move from one commit to the next.
  The outputs shown are checked by tests/test_docs.py.
- `client.retire(unique_identifier, reason, state=None)`: Rust's
  `client.retire`, over `kmip_retire`.
- `await pool.retire(unique_identifier, reason, state=None)` on an
  `AsyncPool`: the same without blocking, over `kmip_async_retire`.
  `Batch` has no `retire`: it is several messages, not one request.
- `Options.connect_retry`: Rust's `ClientBuilder::connect_retry`.
- `kmipkit.vendors` is imported with `kmipkit`.
- `Options.exchange_timeout_ms`: the longest a whole exchange may take
  (writing a request and reading its whole answer), Rust's
  `ClientBuilder::exchange_timeout`. 0, the default, or negative: no bound
  beyond `timeout_ms` for each read and write. When it passes the call
  raises `TimeoutFailure`, and is sent again only as `retry` says.
- `identifier_check` on `Options`, `Call`, `Batch` and `Settings` (so
  `Client.set_settings` and `Client.settings()` too), with the enumeration
  `IdentifierCheck` (`MATCH`, the default, and `OFF`): a response to an
  operation on one object (Get, Activate, Revoke, Destroy, Encrypt,
  Decrypt, Sign, Get Attributes...) that names another object than its
  request did raises `InvalidResponse`, naming both; in a batch, an answer
  to a request by `Id.placeholder()` or `Id.index(n)` must name an object
  an earlier request returned. Nothing changes on the wire, and no profile
  sets it. Its hint names `identifier_check = IdentifierCheck.OFF` in
  `Options` or `Call`.

### Changed

- The docstrings of `delete_attribute`, `get_attributes` and their
  `_request` functions say that the tag of a vendor's attribute is taken
  too, not only a standard one's.
- **Breaking.** The methods of the 24 shortcuts require the arguments of
  the Rust call, as Rust, Java and Go do: `create(object_type)`,
  `create_key_pair(algorithm, length)` (both were optional), `register(object)`,
  `get(unique_identifier)`, `encrypt(unique_identifier, data)`... A call
  that left one out (`client.create(attributes=...)`) is a `TypeError`;
  pass the value, or `None` where the field may be absent
  (`client.delete_attribute(key, None, current_attribute=value)`), or send
  the request form. A *Create Key Pair* without algorithm and length is
  `client.send(CreateKeyPairRequest(...))`.
- Renamed `Item.byte_string` to `Item.bytes` (a Byte String; `get_bytes()`
  reads it). There is no alias: `Item.byte_string(tag, data)` becomes
  `Item.bytes(tag, data)`.
- `Client.version` and `AsyncPool.version` return a `Version` (they
  returned an `int`); it is still the same number (`== 0x0201`), and
  `str()` writes it `"2.1"`. The `version` given to `Handler.on_query` is
  a `Version` too.
- The hint of a server that does not know a value of an enumeration
  (*Unknown Enumeration*) on a connection in TTLV says to check the values
  given, instead of naming the settings of JSON and XML names; those, and
  the profile, are named only where they can be the reason (from the C
  library).
- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding, instead of saying that a trace shows the
  message: a trace has no message for bytes that are not one.
- The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) says what to do, with the
  names of this language: the profile of a server that writes names of its
  own and the raw send on a connection in TTLV (`Options.profile` and `Client.send_raw`).
- `Profile.find` gives the profile with the product's own name:
  `Profile.find("cosmian_kms", "5.30.0") == Profile("Cosmian KMS", "5.30.0")`.
- Masks are written by the names of their bits in JSON, as in XML and in
  KMIP's test cases, since the C library writes them so by default: a
  program that relied on numbers sets `mask_names=MaskNames.NUMBER` or the
  server's profile.
- A JSON or XML response that cannot be read says `the response is not
  valid KMIP JSON: ...` (it said `not a KMIP message: ...`), still
  `InvalidResponse`. A request that cannot be written in XML (a control
  character in a text) is `InvalidRequest`, and nothing was sent; it was
  an invalid response.
- `Listener.close()` interrupts an `accept()` that waits, in any thread,
  within a few milliseconds (it raises `ListenerClosed`), then waits for it
  and releases the port; it used to wait until a server connected or the
  accept timeout passed. `accept()` on a closed listener raises
  `ListenerClosed`; it raised `ValueError`.
- `ListenerOptions.accept_timeout_ms`: 0, the default, is now 5 minutes;
  negative waits for as long as it takes (it was 0 or negative). A
  `TimeoutFailure` from `accept()` is "accept again"; the examples and the
  guide do so.
- The `ctypes` structures of every response, of `kmip_buffer`,
  `kmip_event`, `kmip_profile_entry`, `kmip_retry`, `kmip_vendor`,
  `kmip_transport` and `kmip_handler` start with `size`, as the C ABI's now
  do; the package sets it on what it gives the library (each vendor of a
  list too).
- Installing: the repository's Git history is in SHA-1 now (it was in
  SHA-256), and `uv pip install` and `uv add` from the Git address work,
  as `pip install` did (docs/python/install.md). Either brings the package
  only; the native library is still built with cargo. Every commit has a
  new name.
- The repository is `NeverWe1come/KMIPKit` (it was `KMIPKit-Final`), and
  its main branch is `main` (it was `master`): the `Repository` and
  `Documentation` addresses of `pyproject.toml`, and the Git address to
  install from, say so.
- `repr` of `Attributes` shows each attribute with its value, by the names
  KMIP gives them, hiding what may be secret:
  `<Attributes Name='k', State=PreActive, CryptographicUsageMask=Encrypt|Decrypt>`;
  it listed only the tags.
- The examples: `certificate.py` sends Cosmian's subject structure when
  `KMIP_PROFILE` names Cosmian KMS (`KMIP_VENDOR` is gone);
  `_common.retire` and `key_lifecycle.py` use `client.retire`.
- A hint names `kmipkit.vendors.Cosmian.CertificateAttributes`,
  `Client.retire` and `Item.decode` where the C library names its
  functions.
- `Item.key_bytes` on an object with no key in bytes says which it is and what to
  read instead (the C library's change): a Certificate, a Certificate
  Request or an Opaque Object (whose bytes are their *Certificate Value*,
  *Certificate Request Value* or *Opaque Data Value*, the hint says), a
  wrapped key, a key in a transparent format or a credential. Still an
  invalid argument.
- The messages of OpenSSL's errors leave out the file and line of
  OpenSSL's source (`../ssl/statem/statem_clnt.c:2124`), and a failed
  handshake no longer says `the handshake failed: ` twice (the Rust
  library's change); the troubleshooting page shows the new text.
- `repr(item)` shows the item's value, as `repr` of `Attributes` shows
  each attribute: `<Item State=PreActive>`,
  `<Item CryptographicUsageMask=Encrypt|Decrypt>`, a structure with its
  fields in braces, a Byte String or a Big Integer by its size only, a
  password never. It showed the tag and the type only
  (`<Item STATE ENUMERATION>`).
- `Client.add_vendor` also gives the product's names in JSON and XML: from
  the call on every exchange writes and reads them as a vendor of
  `Options.vendors` does from the start (it only checked requests against
  the product's version).
- `AsyncPool.validate_request` and `AsyncPool.preview_request` need no
  connection of the pool: they neither open one nor wait for one, and
  return at once, without a thread (they waited for a connection on
  another thread).
- A client over a transport of the program's (`Client.over`) closes the
  transport (its `close`) as soon as an exchange fails, not only when the
  client is closed; every later call raises `ConnectionFailure` without
  sending anything.
- A panic of the native library (a defect) no longer ends the process
  (the C library's change): a call raises `InternalError`
  (`Status.INTERNAL`), a request of an `AsyncPool` that the library loses
  raises it instead of never completing, and a getter of the library
  returns an empty value (docs/c/safety.md).
- `Listener(options)` refuses half an identity (`certificate_file`
  without `key_file`, `certificate_pem` without `key_pem`) with
  `InvalidArgument`, as `Client` does (the C library's change); before,
  it was left out in silence.

### Fixed

- `Client.send_raw` gives every attribute of the payload. With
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
- An `AsyncPool` whose awaits were cancelled is no longer collected while
  its requests run in the library: each request in flight keeps its pool.
  A pool nobody closed is freed on a `kmipkit-free` thread, never where it
  was collected: on the event loop's thread that blocked the loop until
  every request was answered, under the lock of the pending answers it
  could deadlock, and on the pool's own thread the trace function could
  be freed while the library still called it. The thread holds the trace
  function until the free returns; once the pool is collected, its trace
  is no longer called. A trace of an `AsyncPool` runs marked as the
  pool's thread, so a `close()` from it raises `RuntimeError` instead of
  waiting for its own thread (external audit: BUG-03, NEW-05, NEW-06).
- Hardening: a call that waits for its turn on an object whose closing has
  begun is refused at once, not when the call before it ends (PY-01; no
  object of the package could wait there, so nothing changes for a
  program).
- Documented: the `bytes` a transport of the program's own is handed
  (`Transport.exchange`) cannot be erased (SEC-02).
