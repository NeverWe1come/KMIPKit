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

> **Status:** `version` and `spec` exist today. The rest is the plan, built in the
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
A tree of TTLV values (`Structure`, `Integer`, `TextString`, ...) and the binary
encoder and decoder, with size and depth limits. It knows nothing about
operations; it accepts any tag in the KMIP and extension ranges. Validation
against a version belongs to `protocol`.

### `codec`
Converts between the TTLV tree and the JSON and XML encodings defined in the
KMIP Profiles. Names come from the generated tables, so there is exactly one
place that maps a tag to its JSON/XML name.

### `protocol`
The typed model of KMIP:

- `message`: request and response messages, headers and batch items. **All**
  message-level differences between 2.x and 3.0 live here.
- `objects`: managed objects (keys, certificates, secret data, ...).
- `attributes`: the typed attribute model.
- `operations/`: one file per operation, each with a `XxxRequest` and
  `XxxResponse` type implementing the `Operation` trait (see
  [decision 0006](decisions/0006-request-response-per-operation.md)).

Everything in `protocol` is pure: it turns typed values into TTLV and back for a
given `Version`, without I/O.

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
3. `ttlv`.
4. `codec` (XML first, needed to read the OASIS test vectors; then JSON).
5. `protocol::message`, objects and attributes.
6. A first end-to-end slice: Create, Get and Destroy through TLS and the fluent
   client, to validate the design early.
7. The remaining operations, by group.
8. HTTPS.
9. Server-to-client operations.
10. Interoperability testing against real servers.
