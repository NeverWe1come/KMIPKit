# Changelog: the C library `kmipkit_c`

All notable changes to the C library `kmipkit_c`: the crate `kmipkit-ffi`, its headers and the prebuilt libraries of a release are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: MAJOR when a program that uses it has to change, MINOR when
something is added (an operation, a setting, a KMIP version), PATCH for a
fix. While the version is 0.x, a MINOR version may break.

A change to the library or its headers adds a line under **Unreleased** in the same commit. A
release moves those lines under a heading with its version and date, and
bumps the version in `crates/kmipkit-ffi/Cargo.toml`; the tag `c-vX.Y.Z` and the GitHub release are
then made by the release workflow ([docs/releases.md](../../docs/releases.md)).

The binary interface has a number of its own, `KMIP_ABI_VERSION`
(`kmip_abi_version()`), which changes only when a program built against an
older header can no longer use the library. Every entry that changes it
says so, and the heading of the release gives the new number.

## [Unreleased]

The first release, not yet made. ABI 1. What it has:

### Added

- The whole Rust library behind a C header: one function per operation,
  a structure in and a structure out; handles for a connection, a pool, a
  list of attributes, a batch and an item of a message.
- `kmipkit.h`, `kmipkit_operations.h` and `kmipkit_constants.h`, generated
  from the Rust source and the tables of the specification; valid C99 and
  C++11.
- An asynchronous pool (`kmip_async_*`, feature `async`, the default).
- Answering the requests a server sends (listener, `kmip_respond`).
- `KMIP_ABI_VERSION` and `kmip_abi_version()`: the number of the binary
  interface, which the bindings check when they load the library.
- `make install` (headers, `libkmipkit_c.so.<abi>`, the static library,
  `kmipkit.pc`) and `make dist` (the same, relocatable).
- The feature `vendored-openssl`, which builds OpenSSL into the library.
- Server profiles and the settings of a call: `kmip_options` gains
  `tag_names`, `mask_names`, `json_numbers`, `json_date_times`,
  `structure_types`, `xml_namespace`, `text_reading`, `negotiation`,
  `profile_product` and `profile_version`; `kmip_call` gains every setting
  that concerns one message; `kmip_naming` a field per form;
  `kmip_listener_options` a `naming`; with their `KMIP_*` constants,
  `kmip_profile_check` and `kmip_batch_set_call`. The fields are at the end
  of their structures, and 0 says nothing: `KMIP_ABI_VERSION` stays 1.
- What Rust has of the profiles and the settings, so that every binding has
  it too: `kmip_profile_count`, `kmip_profile_at` and `kmip_profile_find`
  (every profile, and one by product and version, as a `kmip_profile` that
  lives as long as the program); `kmip_profile_product`,
  `kmip_profile_version`, `kmip_profile_name`, `kmip_profile_vendor`;
  `kmip_profile_entry_count` and `kmip_profile_entry_at` (each setting with
  its note: `kmip_profile_entry`); `kmip_profile_settings` and
  `kmip_profile_negotiation`; the settings as one structure, `kmip_settings`
  (`KMIP_SETTINGS_INIT`), which `kmip_client_set_settings` gives to a
  client already connected and `kmip_client_settings` reads back. Only
  functions and structures are added: `KMIP_ABI_VERSION` stays 1.
- The example `profiles.c`: two servers, one with the profile of Cosmian
  KMS 5.30.0, the same code for both, and a request with a setting of its
  own.
- `keep_unread_answer` (`int64_t`) at the end of `kmip_options`,
  `kmip_call` and `kmip_settings`: keeps the start of an answer that
  arrived whole and cannot be read in the error (0 says nothing, negative
  keeps nothing, positive up to that many bytes, never more than
  `KMIP_UNREAD_ANSWER_MAX`, 1 MiB). Off by default; no profile sets it.
  `kmip_error_unread_answer`, `kmip_error_unread_answer_length`,
  `kmip_error_unread_answer_encoding` and `kmip_error_unread_answer_text`
  read it from the error, which erases it when freed; the message, the
  hint and the trace never have it. Fields at the end and functions only:
  `KMIP_ABI_VERSION` stays 1.
- The hint of an answer that cannot be read names `keep_unread_answer` in
  `kmip_options` or `kmip_call`, and `kmip_error_unread_answer`.
- `kmip_async_send_raw`: `kmip_send_raw` through an asynchronous pool, with
  the same guarantee; the completion's `response` is the payload, a
  `const kmip_item *` lent for the call.
- `kmip_listener_close`: interrupts a `kmip_listener_accept` that waits, in
  any thread, within a few milliseconds; it and every later accept return
  the new `KMIP_STATUS_LISTENER_CLOSED` (13). `kmip_listener_free` from
  another thread interrupts it too and waits for it to return.
- `KMIP_BUFFER_INIT` and a `KMIP_<OPERATION>_RESPONSE_INIT` for every
  response structure.
- The hint of a refusal that sounds like a server that does not read a
  form of JSON or XML (a mask or an enumeration value written by name)
  names the setting (`mask_names = KMIP_MASK_NAMES_NUMBER`,
  `enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL`) and the
  profiles (`profile_product` and `profile_version`), and fits how the
  request was written: on TTLV, or with the setting already given, it says
  something else (a refusal with *Unknown Enumeration*: check the values
  given). A client over a transport of the caller (`kmip_client_over`)
  knows it carries TTLV.
- Structures from named fields, made by the Rust types:
  `kmip_item_cryptographic_parameters` (from a
  `kmip_cryptographic_parameters`, `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT`),
  `kmip_item_cryptographic_domain_parameters`,
  `kmip_item_revocation_reason`, `kmip_item_name` (written as the
  connection's version does), `kmip_item_key_block` and the objects of
  *Register* around it, `kmip_item_symmetric_key`, `kmip_item_private_key`,
  `kmip_item_public_key`, `kmip_item_secret_data` (which take the block),
  and `kmip_item_certificate`.
- `kmip_item_get_protocol_version` reads a *Protocol Version* of *Discover
  Versions* as `KMIP_VERSION_*` numbers it; `kmip_version_name` writes a
  version as `"2.1"`.
- `kmip_item_cosmian_certificate_attributes` (from a
  `kmip_cosmian_certificate_attributes`): Cosmian KMS's *Certificate
  Attributes* for *Certify*, every field written as that server requires.
  `certificate.c` uses it.
- `crates/kmipkit-ffi/tests/hints.txt`: every hint as C gives it, checked
  by the tests; the bindings' tests translate each line and fail on a name
  their API does not have.
- The quickstart reads `KMIP_PROFILE` ("Cosmian KMS 5.30.0") for a known
  server; the guide shows it on its first pages. Installing from the
  archive of a release: its `kmipkit.pc` adds no rpath, so the program is
  linked with `-Wl,-rpath,<archive>/lib` (docs/c/building.md).
- The docs: an active key is revoked before it is destroyed because KMIP
  says so (2.1 §6.1.15), though a server may not enforce it (Cosmian KMS
  5.30.0 does: it refuses with *Wrong Key Lifecycle State*; a key it
  destroyed in the trial had been re-keyed, and its Re-Key leaves the old
  key Deactivated); `timeout_ms` and `connect_timeout_ms` say what each
  bounds.
- The shortcuts of the Rust client that fill more than their arguments
  (docs/c/shortcuts.md, decision 0028): `kmip_create_request_set_aes_key`,
  `kmip_create_request_set_symmetric_key`,
  `kmip_create_key_pair_request_set_algorithm` (the algorithm and the
  length first in the list of attributes) and
  `kmip_register_request_set_object` (the object type read from the
  object); with `kmip_attributes_add_usage`,
  `kmip_item_attribute_reference` and `kmip_item_object_type`, which the
  bindings use for theirs. The quickstart and `key_lifecycle.c` use them;
  the guide shows the request written field by field too. Functions only:
  `KMIP_ABI_VERSION` stays 1.
- `kmip_retire(client, id, reason, state, &response, &error)`: Rust's
  `client.retire`, *Get Attributes* of the *State* (unless `state` gives
  it), *Revoke* only if Active, then *Destroy*.
- `kmip_async_retire(pool, id, reason, state, completion, user, &error)`:
  `kmip_retire` through an asynchronous pool, without waiting; the
  completion receives a `const kmip_destroy_response *`. Only a function is
  added: `KMIP_ABI_VERSION` stays 1.
- `kmip_options.connect_retry`, a `kmip_retry`: how `kmip_connect` (and a
  pool opening a connection) tries again to open the first connection.
  Null, the default: one attempt. Appended at the end of `kmip_options`, so
  a program built against the earlier layout still works (its `size` is
  smaller).
- `exchange_timeout_ms` at the end of `kmip_options`: the longest a whole
  exchange may take; 0 (the default) or negative, no bound. Additive: ABI 1.
- `identifier_check` at the end of `kmip_options`, `kmip_call` and
  `kmip_settings`, with `KMIP_IDENTIFIER_CHECK_MATCH` (the default) and
  `KMIP_IDENTIFIER_CHECK_OFF`: a response about another object than the
  request named fails with `KMIP_STATUS_INVALID_RESPONSE`. Additive: ABI 1.

### Changed

- The hint of an answer that is not TTLV that can be read says to check
  the port and the encoding, instead of saying that a trace shows the
  message: a trace has no message for bytes that are not one.
- The hint of a JSON or XML answer that is not KMIP
  (`the response is not valid KMIP JSON: ...`) names the profile
  (`profile_product` and `profile_version`) and `kmip_send_raw` on a
  connection in TTLV, as the Rust library's does.
- The hint of a response with an attribute the library cannot read
  (`KMIP_UNREADABLE_ATTRIBUTES_KEEP`) names the profiles too: a known
  server's profile sets what it needs. A hint that names an operation of
  the Rust client names the C function (`kmip_encrypt`, `kmip_sign`).
- A *Name* given as an item (`kmip_item_name`, or a structure of *Name
  Value* and *Name Type*) in a field of a request, such as `new_attribute`
  of *Add Attribute*, is read in the form it was written in and sent in
  the form of the connection's version, as a *Name* of a
  `kmip_attributes` already was: a structure on a KMIP 3.0 connection, or
  a text on a 2.x one, was refused before.
- The repository is `https://github.com/NeverWe1come/KMIPKit` (the `URL`
  of `kmipkit.pc`; it was `KMIPKit-Final`), and its history is in SHA-1:
  cloning it no longer needs Git 2.29.
- Masks are written by the names of their bits in JSON
  (`"Encrypt|Decrypt"`); they were numbers. `KMIP_MASK_NAMES_NUMBER`, or
  the profile of Cosmian KMS, writes numbers.
- `kmip_send_raw` is `Client::send_raw` of the Rust library, which gives
  the payload with nothing taken out: see Fixed. A JSON or XML response that
  cannot be read says `the response is not valid KMIP JSON: ...` in
  `kmip_error_message` (it said `not a KMIP message: ...`); its status is
  `KMIP_STATUS_INVALID_RESPONSE`, as before.
- A request that cannot be written in XML (a control character in a text)
  fails with `KMIP_STATUS_INVALID_REQUEST` and `kmip_error_nothing_was_sent`;
  it was `KMIP_STATUS_INVALID_RESPONSE`.
- **Breaking (ABI, before the first release: `KMIP_ABI_VERSION` stays
  1).** Every structure the library writes into starts with `size_t size`,
  as the input structures do: every `kmip_*_response` (`size`, then
  `owner`), `kmip_buffer` (`size`, `data`, `len`), and the structures the
  library makes and lends, `kmip_event` and `kmip_profile_entry`, whose
  `size` the library sets. A response or a buffer starts from its `_INIT`
  macro; the library writes only the fields that fit in `size` and nothing
  past it; a `size` of 0 (as `{0}` leaves it), or one too small for what
  must be written (the owner of a response, the pointer and length of a
  buffer), is refused with `KMIP_STATUS_INVALID_ARGUMENT`.
  `kmip_response_free` and `kmip_buffer_free` accept such a structure and do
  nothing. A response given to a completion has its `size` set.
- **Breaking (ABI, `KMIP_ABI_VERSION` stays 1).** `kmip_retry`,
  `kmip_vendor`, `kmip_transport` and `kmip_handler` start with `size_t
  size` too, with `KMIP_RETRY_INIT`, `KMIP_VENDOR_INIT`,
  `KMIP_TRANSPORT_INIT` and `KMIP_HANDLER_INIT`: every structure a pointer
  is passed to now has one, and the library reads no more of it than
  `size` says. A size of 0 is `KMIP_STATUS_INVALID_ARGUMENT` (`kmip_options`
  names the field: `retry`, `vendors`). Each element of `kmip_options.vendors`
  has the size too, the same in all: the library steps through the array
  by it. A designated initialiser without `.size` is refused; start from
  the macro and set the fields after.
- **Breaking.** `accept_timeout_ms` of `kmip_listener_options`: 0, the
  default, is now 5 minutes; a negative number waits for as long as it
  takes (before, 0 and negative numbers both waited for ever).
  `KMIP_STATUS_TIMEOUT` from `kmip_listener_accept` means "accept again",
  and its hint names `kmip_listener_options.accept_timeout_ms`. A loop
  that relied on the wait having no end treats `KMIP_STATUS_TIMEOUT` as
  "accept again", or sets a negative `accept_timeout_ms`.
- `kmip_listener_free` no longer requires that no thread be in
  `kmip_listener_accept`: it interrupts it and waits for it.
- The hints name `kmip_retire`, `kmip_export`, `kmip_get_attributes`,
  `kmip_revoke`, `kmip_item_cosmian_certificate_attributes` and
  `kmip_attributes_add_item` where Rust's name those of its own.
- The doc of `kmip_item_cosmian_certificate_attributes` says to add the item
  with `kmip_attributes_add_item`, as the example does (it said
  `kmip_attributes_add_raw`).
- The examples: `common_options()` applies the profile `KMIP_PROFILE`
  names, for every example; `certificate.c` sends Cosmian's subject
  structure when it names Cosmian KMS (`KMIP_VENDOR` is gone);
  `common_retire` and `key_lifecycle.c` use `kmip_retire`; `batch.c` and
  `async_pool.c` build the key with `kmip_create_request_set_aes_key` and
  `kmip_attributes_add_usage`.
- `kmip_object_key_bytes` on an object with no key in bytes says which it
  is and what to read instead: its message names a Certificate, a
  Certificate Request or an Opaque Object (whose bytes are their
  *Certificate Value*, *Certificate Request Value* or *Opaque Data Value*,
  the hint says), a wrapped key, a key in a transparent format or a
  credential, and its hint says what to do; it was one message for all,
  with no hint. Still `KMIP_STATUS_INVALID_ARGUMENT`, and `out` untouched.
- The messages of OpenSSL's errors leave out the file and line of
  OpenSSL's source (`../ssl/statem/statem_clnt.c:2124`), in every language
  (the Rust library's change; [its changelog](../kmipkit/CHANGELOG.md)).
- `kmip_async_request_validate` and `kmip_async_request_preview` need no
  connection: they neither open one nor wait for one, and may be called
  from a completion function.
- `kmip_client_add_vendor` also gives the product's names in JSON and XML
  from then on, as a vendor of `kmip_options` does.
- A client of `kmip_client_over` closes its transport (calls `close`) when
  an exchange fails, and every later call fails with
  `KMIP_STATUS_CONNECTION` without sending anything: a late answer is never
  read as the answer to the next request.
- Every function of the header catches a panic of the library (a defect):
  one that returns a status returns `KMIP_STATUS_INTERNAL`; one that
  returns a pointer, a number or a `bool`, null, 0 or `false`; a `_free`
  stops. Before, about half of them, getters and frees among them, would
  have ended the process.
- A completion function whose request the library lost (a panic) is
  called with `KMIP_STATUS_INTERNAL`, instead of never.
- `kmip_listener_bind` refuses half an identity (`certificate_file` without
  `key_file`, `certificate_pem` without `key_pem`) with
  `KMIP_STATUS_INVALID_ARGUMENT`, as `kmip_connect` does; before, it was
  left out in silence.

### Fixed

- A response the library cannot fill is refused before the request is
  sent. `kmip_send`, `kmip_send_with` and every `kmip_<operation>` checked
  the response structure (null, a `size` of 0 as `{0}` leaves it, or too
  small for its `owner`) only when writing the answer: the server had
  already done the request (a key created, a key destroyed), the call
  returned `KMIP_STATUS_INVALID_ARGUMENT`, and `kmip_error_nothing_was_sent`
  said true, so a program that tried again could create a second key. Now
  every argument of a function that sends is checked before anything
  leaves: the response, the `payload` of `kmip_send_raw`, the `results` of
  `kmip_batch_send`, the completion of the `kmip_async_*` functions (before
  anything is queued, as before), and the place for the result of
  `kmip_connect`, `kmip_client_over`, `kmip_pool_get`, `kmip_pool_try_get`
  and `kmip_listener_bind` (which connected, or took the port, first).
  `KMIP_STATUS_INVALID_ARGUMENT` now always means that nothing was sent.
  The bindings for Java, Python and Go were not affected: they make every
  response structure themselves, with its `size`.
- `kmip_send_raw` gives every attribute of the payload. With
  `KMIP_UNREADABLE_ATTRIBUTES_KEEP` in the call, the connection or its
  profile, it left out the attributes a typed response would set apart in
  `unread_attributes`, although it says it gives the payload as the server
  sent it.
- A request of a structure the connection's KMIP version does not have
  fails naming that structure (`Constraints does not exist in KMIP 2.0`),
  as in Rust; before, it named the first field inside it (`Constraint`).
- Hints (found by an independent evaluation against Cosmian KMS 5.30.0):
  a mask of one bit refused by name in JSON or XML (`Encrypt`) now has the
  hint a mask of several bits had; *Permission Denied* names the object's
  state besides the client's identity (Cosmian denies a *Get* of a
  Deactivated key, and gives it with *Export*); *Wrong Key Lifecycle State*
  has a hint, which says what each state allows and names `kmip_revoke` and
  `kmip_retire`; Cosmian's refusal of a *Certify* subject names its *Certificate
  Attributes* structure, and the profile when the connection has none.
- `kmip_async_pool_new` stops and waits for the pool's thread when the
  first connection fails, instead of leaving it to end by itself.
- `kmip_listener_accept` gives back its place in the count
  `kmip_listener_free` waits for, even if accepting panics.
- A list whose first element has no `size`, or whose `count` of elements
  cannot be in memory, is refused before anything is reserved for it.
- Key material given in `key_pem` or `pkcs12` (of `kmip_options` and
  `kmip_listener_options`), the request given to `kmip_respond`, and an
  answer of a caller's transport that is replaced or left unread are
  erased when dropped.
- `kmip_respond` reads the request once, and within the default limits;
  `kmip_connection_serve` reads each request within the limits of its
  listener (`max_message_size`, `max_depth`).
