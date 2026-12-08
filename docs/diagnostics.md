# Diagnostics: finding out why something does not work

Four tools, from the cheapest to the most detailed.
`crates/kmipkit/examples/diagnostics.rs` uses all of them.

## 0. The kind of error

`Error::kind()` says which of twelve kinds a failure is: what a program
decides by before, or instead of, looking inside the error.

| Number | `ErrorKind` | What happened | Was anything sent? |
|---|---|---|---|
| 1 | `Configuration` | A setting cannot be used: an unreadable certificate, a refused cipher list. | No. |
| 2 | `Connection` | The connection could not be opened, or was lost. | Perhaps. |
| 3 | `Timeout` | The server did not answer in the time allowed. | Perhaps. |
| 4 | `Tls` | The TLS handshake failed. | No. |
| 5 | `InvalidRequest` | The request is not one KMIP allows in the connection's version, is too large, or uses what the declared product lacks. | No. |
| 6 | `InvalidResponse` | What the server answered is not a valid KMIP response. | Yes: the server may have done it. |
| 7 | `Server` | The server refused or failed: `Error::Server` has its *Result Reason* and message. | Yes. |
| 8 | `Pending` | The server is doing it asynchronously: ask later (`Client::poll`). | Yes. |
| 9 | `NotPerformed` | A request of a batch the server skipped because an earlier one failed. | Yes, and not done. |
| 10 | `PoolTimeout` | Every connection of the pool was in use for too long. | No. |
| 11 | `NoCommonVersion` | The server speaks none of the client's KMIP versions. | Only *Discover Versions*. |
| 12 | `Http` | The HTTPS request was not answered with a KMIP message: a status other than 200. | Perhaps. |

```rust
use kmipkit::ErrorKind;

match client.create_aes_key(256).send() {
    Ok(created) => println!("{}", created.unique_identifier),
    // Nothing reached the server: asking again cannot make a second key.
    Err(error) if error.kind().nothing_was_sent() => return Err(error.into()),
    Err(error) if error.kind() == ErrorKind::Timeout => { /* was it made? Locate. */ }
    Err(error) => return Err(error.into()),
}
```

**The numbers are part of the interface.** A kind keeps its number in every
version of the library and in every language that uses it through C; a new
kind gets the next number; zero is never an error
([decision 0018](decisions/0018-errors-have-a-kind-with-a-number.md)).
A test in `client/kind.rs` is the list that must not change.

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

For a request built by hand, the one given to `Client::send` or
`Client::send_with`, the same two are `Client::validate_request` and
`Client::preview_request`; in C, `kmip_request_validate` and
`kmip_request_preview` ([c-abi.md](c-abi.md)).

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
