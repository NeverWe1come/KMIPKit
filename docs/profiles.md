# Server profiles and settings

KMIP servers differ: in the forms they read where KMIP allows two, and in
what they do where they do not follow KMIP. This library does what KMIP
says unless it is told otherwise, and keeps what each known server needs in
a **profile**: the settings that make the client work with one product at
one version, each with the reason.

- [Three levels](#three-levels): the call, the connection, the profile, the
  standard.
- [Profiles](#profiles): which exist, how to choose one, and what an unknown
  version does.
- [Every point where servers differ](#every-point-where-servers-differ): the
  inventory, with the default, the setting, and who may change it.
- [Adding a profile](#adding-a-profile).

The decision is [0022](decisions/0022-server-profiles-and-settings-precedence.md);
what the library does for each server it was tested against is in
[interop.md](interop.md#servers-tested).

## Three levels

What a message uses is decided, the most specific first, by:

1. **The call**: `Call` (`client.create_aes_key(256).mask_names(MaskNames::Number)`),
   `Batch` (`client.batch().mask_names(..)`), and `CallOptions` for a
   request built by hand (`send_with`, `send_raw`, `validate_request`,
   `preview_request`); the asynchronous client has the same. In C,
   `kmip_call` and `kmip_batch_set_call`.
2. **The connection**: `Client::builder(host)` and the pools made from it,
   or `Client::set_settings` later
   ([on a live connection](#changing-the-settings-of-a-live-connection)).
   In C, `kmip_options`, or `kmip_client_set_settings` later.
3. **The server's profile**, if the connection has one
   (`ClientBuilder::profile`; in C, `profile_product` and `profile_version`
   of `kmip_options`).
4. **The standard**, for what none of them says.

```rust
use kmipkit::client::{EnumerationNames, MaskNames};
use kmipkit::{Client, profiles};

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    // Cosmian KMS 5.30.0 reads masks and enumerations only as numbers in JSON.
    .profile(profiles::cosmian_kms("5.30.0")?)
    // The connection comes before the profile...
    .enumeration_names(EnumerationNames::ByName)
    .connect()?;
// ...and a call before the connection.
client
    .create_aes_key(256)
    .mask_names(MaskNames::ByName)
    .send()?;
```

The result does not depend on the order in which a builder is told things:
`.mask_names(..)` before or after `.profile(..)` comes first either way.
`Settings` holds the same choices as values, for a program that reads them
from its configuration (`ClientBuilder::settings`, `Call::settings`,
`Settings::or` to merge two).

A program that talks to several servers makes one client for each, with
that server's profile, and the same calls go to all of them: it never asks
which server it is talking to.

## In each language

Every language has every setting, the profile, and the three levels; only
the spelling changes. Each value is an enumeration of the language; what is
not given (`null`, `None`, `0`) is left to the next level. The pages of each
language say more: [C](c/options.md#how-the-library-behaves-with-a-server),
[Java](java/settings.md#how-the-library-behaves-with-a-server),
[Python](python/settings.md#how-the-library-behaves-with-a-server),
[Go](go/settings.md#how-the-library-behaves-with-a-server).

| | Rust | C | Java | Python | Go |
|---|---|---|---|---|---|
| Every profile | `profiles::ALL` | `kmip_profile_count()`, `kmip_profile_at(i)` | `Profile.all()` | `Profile.all()` | `kmipkit.Profiles()` |
| A profile | `profiles::find(product, version)` | `kmip_profile_find(product, version, &profile, &error)`, or `kmip_profile_check` | `Profile.find(product, version)` | `Profile.find(product, version)` | `kmipkit.FindProfile(product, version)` |
| ...what it sets, and why | `profile.entries()`: `Entry`, `Note` | `kmip_profile_entry_count`, `kmip_profile_entry_at`: `kmip_profile_entry` | `profile.entries()`: `Profile.Entry`, `Profile.Note` | `profile.entries()`: `ProfileEntry`, `ProfileNote` | `profile.Entries()`: `ProfileEntry`, `ProfileNote` |
| ...as settings | `profile.settings()`, `profile.negotiation()` | `kmip_profile_settings`, `kmip_profile_negotiation` | `profile.settings()`, `profile.negotiation()` | `profile.settings()`, `profile.negotiation()` | `profile.Settings()`, `profile.Negotiation()` |
| ...its name and product | `profile.product_name()`, `profile.version()`, `profile.product()` | `kmip_profile_product`, `kmip_profile_version`, `kmip_profile_name`, `kmip_profile_vendor` | `product()`, `version()`, `name()`, `vendor()` | `product`, `version`, `name()`, `vendor()` | `Product`, `Version`, `Name()`, `Vendor()` |
| ...for a connection | `.profile(p)` | `profile_product`, `profile_version` of `kmip_options` | `ClientOptions.profile(p)` | `Options(profile=p)` | `Options.Profile` |
| The connection's settings | `Client::builder(host).mask_names(..)` | fields of `kmip_options` | `ClientOptions.maskNames(..)` | `Options(mask_names=..)` | `Options.MaskNames` |
| A call's settings | `client.create(..).mask_names(..)`, `CallOptions` for `send_with`, `send_raw`, `validate_request`, `preview_request` | fields of `kmip_call` | `Call.maskNames(..)`, given to `send`, `sendRaw`, `validateRequest`, `previewRequest` (of `Client` and `AsyncPool`) | `Call(mask_names=..)`, the `call=` of every operation and of `send`, `send_raw`, `validate_request`, `preview_request` | `CallOptions.MaskNames`, given to `SendWith`, `SendRaw`, `ValidateRequest`, `PreviewRequest`, and to `AsyncPool.Go`, `GoRaw`, `SendRaw` |
| A batch's settings | `client.batch().mask_names(..)` | `kmip_batch_set_call` | `Batch.maskNames(..)` | `Batch(mask_names=..)` | `Batch.MaskNames` |
| The settings as one value | `Settings`, `Settings::or` | `kmip_settings` | `Settings`, `Settings.or` | `Settings`, `Settings.or_` | `Settings`, `Settings.Or` |
| ...given to a connection, a call, a batch | `.settings(s)` of the builder, `Call`, `Batch`, `CallOptions` | the fields of `kmip_options`, `kmip_call` | `ClientOptions.settings(s)`, `Call.settings(s)`, `Batch.settings(s)` | `Options.with_settings(s)`, `Call.with_settings(s)`, `Batch.set_settings(s)` | `Options.SetSettings(s)`, `CallOptions.SetSettings(s)`, `Batch.SetSettings(s)` |
| A client already connected | `client.set_settings(s)`, `client.settings()` | `kmip_client_set_settings`, `kmip_client_settings` | `client.setSettings(s)`, `client.settings()` | `client.set_settings(s)`, `client.settings()` | `client.SetSettings(s)`, `client.Settings()` |
| A listener's forms | `ListenerConfig::naming(Naming)` | `naming` of `kmip_listener_options` | `ListenerOptions.naming(Naming)` | `ListenerOptions(naming=Naming(..))` | `ListenerOptions.Naming` |
| Two servers, one with a profile, and a call with a setting of its own | [`profiles.rs`](../crates/kmipkit/examples/profiles.rs) | [`profiles.c`](../crates/kmipkit-ffi/examples/profiles.c) | [`Profiles.java`](../bindings/java/examples/Profiles.java) | [`profiles.py`](../bindings/python/examples/profiles.py) | [`examples/profiles`](../bindings/go/examples/profiles/main.go) |

The settings, with the values of each (the default first):

| Rust | C constants | Java | Python | Go |
|---|---|---|---|---|
| `tag_names`: `TagNames::{ByName, Hexadecimal}` | `KMIP_TAG_NAMES_*` | `tagNames`: `TagNames.{BY_NAME, HEXADECIMAL}` | `tag_names`: `TagNames.{BY_NAME, HEXADECIMAL}` | `TagNames`: `TagNames{ByName, Hexadecimal}` |
| `enumeration_names`: `EnumerationNames::{ByName, Hexadecimal}` | `KMIP_ENUMERATION_NAMES_*` | `enumerationNames`: `EnumerationNames.{BY_NAME, HEXADECIMAL}` | `enumeration_names`: `EnumerationNames.{BY_NAME, HEXADECIMAL}` | `EnumerationNames`: `EnumerationNames{ByName, Hexadecimal}` |
| `mask_names`: `MaskNames::{ByName, Number}` | `KMIP_MASK_NAMES_*` | `maskNames`: `MaskNames.{BY_NAME, NUMBER}` | `mask_names`: `MaskNames.{BY_NAME, NUMBER}` | `MaskNames`: `MaskNames{ByName, Number}` |
| `extension_names`: `ExtensionNames::{Hexadecimal, ByName}` | `KMIP_EXTENSION_NAMES_*` | `extensionNames`: `ExtensionNames.{HEXADECIMAL, BY_NAME}` | `extension_names`: `ExtensionNames.{HEXADECIMAL, BY_NAME}` | `ExtensionNames`: `ExtensionNames{Hexadecimal, ByName}` |
| `json_numbers`: `JsonNumbers::{Number, Hexadecimal}` | `KMIP_JSON_NUMBERS_*` | `jsonNumbers`: `JsonNumbers.{NUMBER, HEXADECIMAL}` | `json_numbers`: `JsonNumbers.{NUMBER, HEXADECIMAL}` | `JSONNumbers`: `JSONNumbers{Number, Hexadecimal}` |
| `json_date_times`: `JsonDateTimes::{Text, Hexadecimal}` | `KMIP_JSON_DATE_TIMES_*` | `jsonDateTimes`: `JsonDateTimes.{TEXT, HEXADECIMAL}` | `json_date_times`: `JsonDateTimes.{TEXT, HEXADECIMAL}` | `JSONDateTimes`: `JSONDateTimes{Text, Hexadecimal}` |
| `structure_types`: `StructureTypes::{Omitted, Written}` | `KMIP_STRUCTURE_TYPES_*` | `structureTypes`: `StructureTypes.{OMITTED, WRITTEN}` | `structure_types`: `StructureTypes.{OMITTED, WRITTEN}` | `StructureTypes`: `StructureTypes{Omitted, Written}` |
| `xml_namespace`: `XmlNamespace::{Omitted, Written}` | `KMIP_XML_NAMESPACE_*` | `xmlNamespace`: `XmlNamespace.{OMITTED, WRITTEN}` | `xml_namespace`: `XmlNamespace.{OMITTED, WRITTEN}` | `XMLNamespace`: `XMLNamespace{Omitted, Written}` |
| `text_reading`: `TextReading::{Lenient, Strict}` | `KMIP_TEXT_READING_*` | `textReading`: `TextReading.{LENIENT, STRICT}` | `text_reading`: `TextReading.{LENIENT, STRICT}` | `TextReading`: `TextReading{Lenient, Strict}` |
| `unreadable_attributes`: `UnreadableAttributes::{Fail, Keep}` | `KMIP_UNREADABLE_ATTRIBUTES_*` | `unreadableAttributes`: `UnreadableAttributes.{FAIL, KEEP}` | `unreadable_attributes`: `UnreadableAttributes.{FAIL, KEEP}` | `UnreadableAttributes`: `UnreadableAttributes{Fail, Keep}` |
| `negotiation` (the connection only): `Negotiation::{UnreadableIsRefusal, OnlyRefusals}` | `KMIP_NEGOTIATION_*` | `negotiation`: `Negotiation.{UNREADABLE_IS_REFUSAL, ONLY_REFUSALS}` | `negotiation`: `Negotiation.{UNREADABLE_IS_REFUSAL, ONLY_REFUSALS}` | `Negotiation`: `Negotiation{UnreadableIsRefusal, OnlyRefusals}` |
| `identifier_check` (no profile sets it): `IdentifierCheck::{Match, Off}` | `KMIP_IDENTIFIER_CHECK_*` | `identifierCheck`: `IdentifierCheck.{MATCH, OFF}` | `identifier_check`: `IdentifierCheck.{MATCH, OFF}` | `IdentifierCheck`: `IdentifierCheck{Match, Off}` |
| `keep_unread_answer` (a number of bytes, for diagnosing; no profile sets it): `Some(0)` none, `Some(n)` up to n | `keep_unread_answer`, `int64_t`: 0 nothing said, negative none, positive up to that | `keepUnreadAnswer`: `Integer`, `null` nothing said, 0 none | `keep_unread_answer`: `int`, 0 nothing said, negative none | `KeepUnreadAnswer`: `int`, 0 nothing said, negative none |

In Go the constants join the type and the value: `MaskNamesNumber`,
`JSONNumbersHexadecimal`, `NegotiationOnlyRefusals`. A `Naming` (for a
listener, and for encoding an item by hand) says the same with flags, as
`kmip_naming` does: `mask_numbers`, `hexadecimal_tags`... in each
language's spelling.

A value of an entry is the language's own: `Setting::MaskNames(MaskNames::Number)`
in Rust, `KMIP_MASK_NAMES_NUMBER` (with `value_name` `"Number"`) in C,
`MaskNames.NUMBER` in Java and Python, `MaskNamesNumber` in Go. The note is
the same text everywhere.

### Changing the settings of a live connection

`set_settings` (in each language's spelling) changes the settings of one
connection: what it says comes over what the connection had, what it does
not say stays, and a call still comes first. It applies to the calls that
start after it returns, and to the connections the client opens again.

- **A client** serves one call at a time. In C the caller keeps that rule,
  as for every function that takes a `kmip_client`; Java, Python and Go
  hold a lock, so a change made from another thread waits for the call in
  progress and is never seen half-way by one.
- **A client lent by a pool** keeps the change until it goes back to the
  pool, which lends it again as the pool's options say: the next borrower
  never sees what the last one set.
- **A pool and an asynchronous pool** have no settings to change once made.
  Their threads (tasks, goroutines) share them, and what a request would
  use would depend on when it ran. A request that needs other settings says
  so itself: a call, or a batch.

Negotiation is not among them: the version is agreed once, when the
connection opens.

## Profiles

| Function | Product | Versions known | Vendor tables | Measured |
|---|---|---|---|---|
| `profiles::cosmian_kms(version)` | Cosmian KMS | 5.30.0 | `vendors::cosmian` | [results](interop/cosmian-kms-5.30.0-results.md), [discrepancies](interop/cosmian-kms-5.30.0-discrepancies.md) |

`profiles::find(product, version)` finds one by the product's name, in any
case (`"Cosmian KMS"`), or by its function's (`"cosmian_kms"`): for a
program whose configuration names the server. `profiles::ALL` lists them.

**A profile knows only the versions it was prepared for.** Any other is an
error, `profiles::Error::UnknownVersion`, that lists the known ones and, if
there is an older one, says to ask for it explicitly:

```text
the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

A newer server may have fixed what the profile works around, or broken
something else: only the program can decide to use the profile of another
version, and the library does not guess.

A profile is not about the items a vendor adds to KMIP, which are named by
their type where they are used ([vendors.md](vendors.md)). It may name its
product's vendor tables: the connection is then told the product, as
`.vendor(..)` would, so that their names are read in JSON and XML.

### Cosmian KMS 5.30.0

`profiles/cosmian-kms/settings.csv`. Every row has the date, what the
setting changes, what the server does, what the standard says and the test;
`Profile::entries` gives them to a program, and so does every language
([in each language](#in-each-language)).

| Setting | Value | Why |
|---|---|---|
| `mask_names` | `Number` | Over JSON the server refuses a mask written with names (K2 of the [discrepancies](interop/cosmian-kms-5.30.0-discrepancies.md)). |
| `enumeration_names` | `Hexadecimal` | Over JSON it does not read the names with an underscore (`SHA_256`, D1) nor `IDPlaceholder` as an identifier (D2). |
| `extension_names` | `ByName` | *Certify* reads its own *Certificate Attributes* only by name (D5). The profile also declares the product (`vendors::cosmian` at 5.30.0). |
| `unreadable_attributes` | `Keep` | Its answers to *Get Attributes* and *Export* have attributes not as KMIP defines them (D6, D7, D9). |
| `text_reading` | `Lenient` | It writes `SHA256` and `Invalid_Message` (K3). The default already; the profile says it so that the default may change. |
| `negotiation` | `UnreadableIsRefusal` | It answers KMIP 3.0 in the 2.x layout (K1). The default already, as above. |

## Every point where servers differ

Every place where the client makes a choice that a server may need made
otherwise. "Per call" says whether a call can change it; what belongs to the
connection, which all its calls share, cannot. The C names are the fields
of `kmip_options` and `kmip_call` of the same name, with the constants
`KMIP_<SETTING>_<VALUE>` (`KMIP_MASK_NAMES_NUMBER`).

### How JSON and XML are written

The KMIP Profiles (2.1 §5.4 for XML, §5.5 for JSON) allow two forms of
these; a server must read both. The default is the form of KMIP's own
examples and test cases.

| Point | Standard default | Setting | Per call | Cosmian KMS 5.30.0 |
|---|---|---|---|---|
| Tags of KMIP (§5.4.1.3, §5.5.1.3) | by name: `"ActivationDate"` | `tag_names`: `TagNames::Hexadecimal` writes `"0x420001"`, in XML `<TTLV tag="0x420001" ...>` | yes | — |
| Enumeration values (§5.4.1.6.7, §5.5.1.6.7) | by name: `"SymmetricKey"` | `enumeration_names`: `EnumerationNames::Hexadecimal` writes `"0x00000002"` | yes | `Hexadecimal` |
| Masks (§5.4.1.6.4, §5.5.1.6.4) | the names of the bits: `"Encrypt\|Decrypt"`, in XML `"Encrypt Decrypt"` | `mask_names`: `MaskNames::Number` writes `12` | yes | `Number` |
| A vendor's items (§5.4.1.3, §5.5.1.3: no name of their own) | hexadecimal | `extension_names`: `ExtensionNames::ByName` writes the names of the declared products | yes | `ByName` |
| JSON: Integer, Long Integer, Interval, Date-Time Extended, Boolean (§5.5.1.6) | JSON numbers and booleans: `10`, `true` | `json_numbers`: `JsonNumbers::Hexadecimal` writes `"0x0000000A"`, `"0x0000000000000001"` | yes | — |
| JSON: Date-Time (§5.5.1.6.9) | ISO 8601 text in UTC | `json_date_times`: `JsonDateTimes::Hexadecimal` writes `"0x000000003A505520"` | yes | — |
| The type of a structure (§5.4.1.4, §5.5.1.4: optional) | left out | `structure_types`: `StructureTypes::Written` writes `"type":"Structure"`, `type="Structure"` | yes | — |
| XML namespace (§5.4: "if namespaces are required") | none | `xml_namespace`: `XmlNamespace::Written` puts the root element in `urn:oasis:tc:kmip:xmlns` | yes | — |

What allows two forms and is not a setting, and why:

| Point | Written | Why not a setting |
|---|---|---|
| JSON: a Long Integer or Date-Time Extended beyond ±2^52 | a hexadecimal string | A JSON number cannot hold it exactly; the Profiles give the string for that case. With `JsonNumbers::Hexadecimal` every one is a string. |
| JSON: Big Integer | a hexadecimal string | A JSON number cannot hold most of them exactly; the string is always valid. |
| JSON: an enumeration value as a JSON number | never: a name, or a hexadecimal string | The hexadecimal string is the form both encodings share, and every reader must read it. |
| The `name` that may go with a tag in hexadecimal | left out | It repeats the tag; nothing reads it. |
| Hexadecimal digits | upper case | Both cases are KMIP's and every reader must read both. |
| XML: Integer and the other numbers | decimal, as XML Schema says | XML has one form. |
| Spaces and line breaks | none in JSON; one element per line in XML | They mean nothing. |

### How a response is read

Whatever the settings say, every form the Profiles define is read.

| Point | Standard default | Setting | Per call | Cosmian KMS 5.30.0 |
|---|---|---|---|---|
| A name that differs from KMIP's only in underscores (`SHA256` for `SHA_256`), and a hexadecimal number with fewer digits than its width (`0x0000008`, as in the Profiles' own example of a mask) | read: neither can mean something else | `text_reading`: `TextReading::Strict` reads only the forms the Profiles define | yes | `Lenient` |
| An attribute not as KMIP defines it (a Text String where KMIP says Byte String, an attribute of another version) | the response fails: it is not KMIP | `unreadable_attributes`: `UnreadableAttributes::Keep` reads the rest and keeps those as they arrived, in `unread_attributes`; a raw send is never changed ([below](#what-a-raw-send-gives)) | yes | `Keep` |

`Lenient` is on by default because it only reads more: no server that
follows KMIP writes those forms, and reading them harms none
([decision 0022](decisions/0022-server-profiles-and-settings-precedence.md)).

### A response about another object

Not a point where servers differ either: KMIP says it, and a server that
follows KMIP never trips it. It is carried by the same levels so that a
server known to differ can be told apart:

| Point | Standard default | Setting | Per call | Cosmian KMS 5.30.0 |
|---|---|---|---|---|
| The response to an operation on one object (Get, Activate, Destroy, Encrypt...) names another object than its request did | the call fails with `Error::IdentifierMismatch` (kind `InvalidResponse`); in a batch, that request's result | `identifier_check`: `IdentifierCheck::Off` does not compare | yes, and per batch | — (not yet checked against it) |

No profile sets it ([decision 0029](decisions/0029-a-response-names-the-object-of-its-request.md)).

### Seeing an answer that cannot be read

Not a point where servers differ, but carried by the same levels, so that
a call can ask for it alone:

| Point | Standard default | Setting | Per call | Cosmian KMS 5.30.0 |
|---|---|---|---|---|
| An answer that arrived whole and cannot be read (TTLV that is not valid, JSON or XML that is not KMIP) | nothing of it is kept: the error says what is wrong and where | `keep_unread_answer(bytes)`: keeps its start, up to 1 MiB, for `Error::unread_answer` ([diagnostics](diagnostics.md#5-an-answer-that-cannot-be-read)) | yes, and per batch | — |

**No profile sets it, and none can**: the generator of profiles does not
know it (`cargo xtask codegen` fails on a row that names it). What it keeps
can hold secrets, so keeping it is a decision of whoever diagnoses a
server, never a property of the server
([decision 0024](decisions/0024-keeping-an-answer-that-cannot-be-read.md)).
A raw send keeps it as any other call does, as the settings of the call or
the connection say.

### What a raw send gives

A raw send (`Client::send_raw` in Rust, `kmip_send_raw` in C,
`Client.sendRaw` in Java, `Client.send_raw` in Python, `Client.SendRaw` in
Go, and without waiting `aio::Client::send_raw`, `kmip_async_send_raw`,
`AsyncPool.sendRaw`, `AsyncPool.send_raw`, `AsyncPool.SendRaw` and
`AsyncPool.GoRaw`) gives the payload of the response as the server sent it,
for a server the library will not read. No setting rewrites it, whoever
says it (the call, the connection, the pool or its profile):

| Setting | In a raw send |
|---|---|
| `unreadable_attributes` | does not apply: `Keep` sets nothing apart, and every attribute is where the server put it |
| `text_reading` | applies: it says how JSON and XML are read into items, and `Strict` refuses a form the Profiles do not define |
| The settings of how JSON and XML are written (`tag_names` to `xml_namespace`) | apply to the request, as in every call |
| `negotiation` | not a setting of a call: it is used only when the version is agreed |
| `identifier_check` | applies: the payload is not changed, but one about another object than the request named fails as in any other call |
| `keep_unread_answer` | applies: an answer the raw send cannot read either (JSON or XML that is not KMIP, TTLV that is not valid) is kept in the error as the call or the connection says |

So what a raw send gives differs from the message on the wire only by the
decoding of its encoding: in TTLV it is the bytes the server sent, read as
items; in JSON or XML, the items the text says. A text that does not say
items of KMIP (a name KMIP does not define, a document that is not JSON or
XML) fails in a raw send as in any other, with the same error
(`the response is not valid KMIP JSON: ...`); `keep_unread_answer` keeps
that answer in the error, and over TTLV, which has no names, a raw send of
the same request shows what the server answered.

### How the version is agreed

| Point | Standard default | Setting | Per call | Cosmian KMS 5.30.0 |
|---|---|---|---|---|
| The versions the client may agree on | 2.0, 2.1 and 3.0, the newest first | `versions([..])`, or `version(v)` without asking | no: the version is agreed once, for the connection | — |
| An answer to *Discover Versions* that cannot be read | a refusal of the version it was asked in: the next is tried | `negotiation`: `Negotiation::OnlyRefusals` ends the agreement with that error | no, as above | `UnreadableIsRefusal` |

`UnreadableIsRefusal` is the default because a server that speaks KMIP
answers a version it does not have with a refusal, which is read the same
either way: the default harms none, and lets the client agree with a server
that answers in a layout of its own.

### HTTP

| Point | Standard default | Setting | Per call | Profile |
|---|---|---|---|---|
| The path (HTTPS Profile: SHOULD be `/kmip`, SHALL be configurable) | `/kmip` | `https_path(path)` | no: the transport belongs to the connection | — |
| Keeping the connection | kept (`Connection: keep-alive`) | `connection(Connection::PerRequest)` | no | — |
| `Content-Type` (`application/octet-stream`, `text/xml`, `application/json`), `Content-Length`, `Cache-Control: no-cache` | as the HTTPS Profile says | none: the Profile says SHALL | — | — |
| `POST`, HTTP/1.1, `Host`, `Pragma: no-cache` | always | none: what every HTTP server reads | — | — |

### The rest of the connection

| Point | Standard default | Setting | Per call | Profile |
|---|---|---|---|---|
| The encoding | TTLV, which every server must offer | `encoding(Encoding::Json)`... | no | — |
| HTTPS or straight over TLS | straight over TLS, port 5696 | `https()`, `port(n)` | no | — |
| TLS: oldest version, cipher suites, verification | TLS 1.2, OpenSSL's suites, verified | `TlsConfig` ([configuration.md](configuration.md)) | no: TLS belongs to the connection | — |
| Which products the server is | none | `vendor(product)` | no | the product's vendor tables, if any |
| Whether the server may answer later | nothing said (Prohibited) | — | yes: `Call::asynchronous` | — |
| Fields of a vendor in a request | none | — | yes: `Call::extension_field` | — |

Everything else the client decides (timeouts, retries, pools, limits) is in
[configuration.md](configuration.md): those differ between programs, not
between servers.

## Adding a profile

A profile is data, generated into the library like the vendor tables:

1. `profiles/<product>/profile.csv`: one row with `product` (the name
   people use), `vendor` (a directory of `vendors/`, or empty), `versions`
   (the versions the profile was prepared for, separated by spaces) and
   `source` (where what it says was measured).
2. `profiles/<product>/settings.csv`: one row per setting, with
   `setting` and `value` (the names of `Settings` and of the variants of
   their types, in `snake_case`: `mask_names`, `number`), `since` and
   `until` (the versions that need it), and the fields of an `INTEROP`
   note: `date`, `change`, `reason`, `standard`, `tested`
   ([interop.md](interop.md#marking-code-written-for-a-server)).
3. `cargo xtask codegen` writes `crates/kmipkit/src/profiles/generated.rs`:
   a function named after the directory (`cosmian-kms` is
   `profiles::cosmian_kms`) and its table. It fails on a setting, a value
   or a version it does not know, a row without its note, or two rows that
   set one thing for the same version.

A server that needs something no setting does is a reason for a new
setting, with the standard as its default, not for code that asks which
server it is.

The tests are in `crates/kmipkit/tests/profiles.rs` (every form on the wire,
for the connection and for a call, and which level wins),
`crates/kmipkit-ffi/tests/c/abi.c` (the same in C), and in each binding:
`ProfilesTest` in Java, `tests/test_profiles.py` in Python,
`profiles_test.go` in Go. All of them send to a server that answers with the
request as it arrived (`kmipkit-test-server --echo`,
[testing.md](testing.md#the-fake-server)), so what they check is what
reached the wire.
