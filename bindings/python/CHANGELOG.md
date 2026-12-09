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

### Changed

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

### Fixed

- `Client.send_raw` gives every attribute of the payload. With
  `UnreadableAttributes.KEEP` in the call, the connection or its profile,
  it left out the attributes a typed response would set apart, although it
  says it gives the payload as the server sent it.
