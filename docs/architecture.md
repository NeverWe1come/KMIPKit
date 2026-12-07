# Architecture

KMIPKit is a single Rust library crate, `kmipkit`, split into layers. Each layer
only depends on the layers below it.

```
            ┌────────────────────────────────────────────────┐
  public →  │ client        fluent, high-level API            │
            │ s2c           handling server-to-client requests │
            ├────────────────────────────────────────────────┤
            │ transport     TLS (port 5696) and HTTPS, OpenSSL │  ← the only layer doing I/O
            ├────────────────────────────────────────────────┤
            │ protocol      messages, objects, attributes,     │
            │               one Request/Response per operation │
            ├────────────────────────────────────────────────┤
            │ codec         TTLV ⇄ JSON, TTLV ⇄ XML            │
            │ ttlv          TTLV values, binary encode/decode  │
            ├────────────────────────────────────────────────┤
            │ spec          GENERATED tags, enums, masks       │
            │ version       Version, VersionSet                │
            └────────────────────────────────────────────────┘
```

> **Status:** `version`, `spec`, `ttlv`, `codec` and, in `protocol`, messages,
> credentials, attributes and managed objects exist today. The rest is the plan, built in the
> order given at the end of this document.

## Layers

### `version`
The three supported versions (`Version::V2_0`, `V2_1`, `V3_0`) and `VersionSet`,
used everywhere to say "this exists in these versions".

### `spec` (generated)
One Rust enum per KMIP concept: `Tag` (414 tags), 66 enumerations such as
`ObjectType`, `Operation` or `ResultReason`, and 4 bit-mask types such as
`CryptographicUsageMask`. Every tag, value and bit knows the versions in which
it is defined. This is the **only** place where protocol numbers appear.
Shared behaviour lives in the hand-written traits `Enumeration` and `Mask`
(`spec/mod.rs`). See [codegen.md](codegen.md).

### `ttlv`
A tree of items (`Ttlv` = tag + `Value`) and the binary `encode` / `decode`
functions (KMIP §10.1 in all three versions).

- **Tags** are `TagId`s: any 3-byte value outside the specification's *unused*
  ranges, so vendor extensions and tags from newer versions decode instead of
  failing the whole message. `TagId::known()` gives the `spec::Tag`, if any.
- **Strict where the specification is precise:** fixed lengths per item type,
  multiples of eight for structures and Big Integers, booleans only 0 or 1,
  valid UTF-8, children that end exactly where their structure ends, no trailing
  bytes.
- **Lenient where it is silent:** the content of padding bytes is not checked
  (the encoder always writes zeros).
- **Bounded:** `Limits` caps message size (16 MiB) and nesting depth (64) by
  default; `message_length` reads a header to frame messages on a stream.
- **Version-agnostic:** it accepts every item type, including the KMIP 3.0
  ones. Whether an item type or tag is valid for the negotiated version is
  checked by `protocol`.

Open question for the `protocol` layer: whether key material (Byte Strings
holding keys) should be wiped from memory when dropped.

### `codec`
Converts between the TTLV tree and the XML and JSON encodings defined in the
KMIP Profiles (§5.4.1 and §5.5.1, the same in all three versions):
`codec::xml` and `codec::json`, each with `encode`, `decode` and `decode_with`.

- **Names** come from the generated tables (`wire_name`, `tag_values`), so
  there is exactly one place that maps a tag or value to its XML/JSON name.
  Tags and values without a name are written in hexadecimal, so every tree
  converts without loss.
- **Same tree as TTLV:** decoding XML, JSON or TTLV of one message gives equal
  `Ttlv` values. Big Integers are sign-extended to a multiple of eight bytes on
  decoding, as in TTLV.
- **Lenient where the Profiles are, strict elsewhere:** every form the Profiles
  allow is accepted (hex or names, `TTLV` elements, optional `type` for
  structures, the KMIP namespace); anything else (unknown attributes or
  members, stray text, DTDs, fractional numbers) is an error with the path of
  the offending item.
- **Limits:** the `ttlv::Limits` size and depth limits apply to the document.
- Parsing uses two small, widely used crates: `roxmltree` (read-only XML, no
  DTD or external entities) and `serde_json`. Output is written by hand.

### `protocol`
The typed model of KMIP:

- `message`: request and response messages, headers and batch items. **All**
  message-level differences between 2.x and 3.0 live here. *(exists)*
- `credential`: the credentials of a request header. `Debug` output never
  shows passwords, hashes or tickets. *(exists)*
- `attributes`: `Attribute`, one variant per attribute of the specification,
  declared as a table (one line per attribute: Rust value and encoding);
  structured values (`Name`, `Link`, `CryptographicParameters`, ...) have their
  own types. Attributes this library does not know are kept whole
  (`Attribute::Other`). *(exists)*
- `Identifier`: how one object refers to another (*Unique Identifier* fields
  and links), with its per-version encodings. *(exists)*
- `objects`: `ManagedObject` (keys, certificates, secret data, ... and the
  KMIP 3.0 credential objects), the `KeyBlock` they carry and `KeyMaterial`,
  with one variant per *Transparent* key layout. `Debug` output never shows
  key material. *(exists)*
- `operations/`: one file per operation, each with a `XxxRequest` and
  `XxxResponse` type implementing the `Operation` trait (see
  [decision 0006](decisions/0006-request-response-per-operation.md)).

Everything in `protocol` is pure: it turns typed values into TTLV and back for a
given `Version`, without I/O.

Every structure is read with `fields::Reader` and written with
`fields::Writer` (`protocol/fields.rs`), which give the whole layer the same
behaviour:

- **Decoding accepts any field order; encoding is canonical** (the order of the
  specification's tables).
- **Nothing is dropped:** a field that was not read is an error
  (`Error::Unexpected`), so a structure is either understood completely or
  rejected.
- **Version checks come from the generated tables:** reading or writing a tag
  or an enumeration value that does not exist in the message's version is
  `Error::NotInVersion`.
- **Unknown enumeration values are kept** as `Enumerated::Unknown(number)`.

A message is read in the version its own header declares; a version this
library does not support is `Error::UnsupportedVersion`. Batch item payloads
are kept as their list of fields: the operation types (next) decode them.

### `transport`
Moves bytes. Raw TLS on port 5696 and HTTPS (HTTP/1.1 `POST`), both on OpenSSL.
Synchronous; an asynchronous variant can be added later without changing the
layers below, because they never do I/O.

### `client`
What applications use: `Client::connect(...)`, version negotiation, and fluent
builders such as `client.create_aes_key(256).name("x").send()`. Builders only
assemble `protocol` request types; they contain no encoding logic. Server
failures are returned as `Err(Error::Server { .. })`.

### `s2c`
Server-to-client support in two modes: reversing roles on an existing
connection (*Set Endpoint Role*) and a listener for incoming server
connections. Applications implement a handler (`on_notify`, `on_put`); Discover
Versions and Query are answered by default implementations.

## How a request flows

```
client.encrypt(&key, data).send()
  → builds protocol::operations::encrypt::EncryptRequest
  → protocol::message wraps it in a request message for the negotiated Version
  → encoded to TTLV (or JSON / XML through codec)
  → transport sends the bytes, returns the response bytes
  → decoded, matched to the request, EncryptResponse returned
  → client returns the ciphertext, or Err(Error::Server{..}) on failure
```

## Outside the library

| Path | Purpose |
|---|---|
| `crates/xtask` | `cargo xtask check`, `extract-spec` and `codegen`. |
| `spec/` | Tables extracted from the specification (input to code generation). |
| `bindings/` | Future C ABI (`crates/kmipkit-ffi`) and Java and Python bindings. Their generated enums will come from the same `spec/` tables. |

## Build order

1. Repository skeleton, CI, documentation. *(done)*
2. Spec extraction and generated `spec` module. *(done)*
3. `ttlv`. *(done)*
4. `codec`: XML and JSON. *(done)*
5. `protocol`: messages and credentials *(done)*; attributes *(done)*; managed
   objects *(done)*.
6. A first end-to-end slice: Create, Get and Destroy through TLS and the fluent
   client, to validate the design early.
7. The remaining operations, by group.
8. HTTPS.
9. Server-to-client operations.
10. Interoperability testing against real servers.
