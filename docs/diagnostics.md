# Diagnostics: finding out why something does not work

Four tools, from the cheapest to the most detailed.
`crates/kmipkit/examples/diagnostics.rs` uses all of them.

## 1. The error's hint

`Error` says what happened. `Error::hint()` says, when the library can tell,
what may fix it: a setting to check, an option to turn on, a question to ask
the server.

```rust
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
}
```

```text
error: TLS handshake failed: ... unable to get local issuer certificate
hint: check `TlsConfig`: `ca_file` must be the authority that signed the server's certificate, ...
```

A hint is advice for whoever writes the program: it is not part of
`Display`, and it is `None` when the error says all there is to say. Hints
exist for connection and TLS failures, HTTP and encoding failures, the
server's refusals whose *Result Reason* suggests something, a server that
does not read KMIP's enumeration names (`EnumerationNames::Hexadecimal`),
and a response with attributes that are not as KMIP defines them
(`Error::UnreadableAttributes`, which names them, and
`UnreadableAttributes::Keep`).

When you add an error or meet a failure whose cause took time to find, add
its hint in `Error::hint` (`client/mod.rs`) and a line to
`errors_say_what_may_fix_them` (`tests/client_calls.rs`).

## 2. Checking and seeing a request before sending it

```rust
let call = client.create_aes_key(256).name("backups");
call.validate()?;                 // can it be sent on this connection?
println!("{}", call.preview()?);  // the message, as it would travel
call.send()?;
```

`validate` makes, without sending anything, every check that needs no
server: the request can be written in the KMIP version of the connection
(each field, attribute and enumeration value exists in it), it uses nothing
of a vendor that the declared product does not have, and it fits in a
message. `send` makes the same checks, so `validate` is never required: it
is for tests, and for knowing before the server that matters is at hand.

It does **not** know what a particular server supports or requires, and it
does not check the rules of each operation that the specification states in
prose (which fields go together). Those are the server's to enforce.

`preview` returns the whole message as text, credentials included, without
its secrets.

## 3. A trace of every exchange

```rust
let client = Client::builder("kms.example.com")
    .trace(|event| eprintln!("{event}"))
    .connect()?;
```

The function is given an `Event` as each thing happens: `Request`,
`Response` (with the time it took), `Reconnecting`, `Retrying` and `Failed`
(with the error and its hint). `to_string()` gives the event as text; a
program that logs with `log` or `tracing` calls its macro there, and the
library depends on neither.

```text
kmip: request
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Get
    RequestPayload
      UniqueIdentifier: b30eb4ba-be84-41fd-8005-151e6b9d34e2

kmip: response after 1.016643ms
ResponseMessage
  ...
          KeyValue
            KeyMaterial: (32 bytes, hidden)
```

### What a trace never shows

The text is made by `codec::describe`, which **hides every Byte String and
Big Integer** (it shows their size) and the passwords of credentials. A
tree cannot tell a key from a certificate, so it hides them all: keys,
plaintext, ciphertext, IVs, signatures, digests. Tags, enumeration values,
numbers, dates, names and identifiers are shown.

So a trace is safe to write to a log as far as key material goes. Names and
identifiers are in it; if those are sensitive for you, filter the events.

## 4. The message as it arrived

Every response keeps the message it was read from, byte for byte, in
`raw_ttlv`, `raw_json` or `raw_xml` (whichever the connection uses). This
one does have the secrets, and is erased from memory when the response is
dropped ([secrets.md](secrets.md)).

For a response the library refuses to read, the trace shows it (it is
traced before it is interpreted), and `kmipkit::codec::xml::encode` of a
tree gives the standard XML form with everything in it.
