# Diagnostics

Part of the [Rust guide](../rust.md). How to find out why something does
not work, in the order that usually finds it soonest: the kind of the
error and its hint, the request checked and seen before sending it, a
trace of every exchange, the message as it arrived, and an answer that
could not be read. What each tool shows, and what it never shows, is the
same in every language and is in [diagnostics.md](../diagnostics.md); the
first failures people meet, with their messages, are in
[troubleshooting](troubleshooting.md).
[`crates/kmipkit/examples/diagnostics.rs`](../../crates/kmipkit/examples/diagnostics.rs)
uses every tool on this page.

## The kind of error

`Error::kind()` says which of thirteen kinds a failure is
([the table](../diagnostics.md#0-the-kind-of-error)): what a program
decides by before, or instead of, looking inside the error.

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

Every variant of `Error`, and the three questions a program asks of one,
are in [errors](errors.md).

## The error's hint

`Error` says what happened. `Error::hint()` says, when the library can tell,
what may fix it: a setting to check, an option to turn on, a question to ask
the server. It is not part of `Display`, and it is `None` when the error
says all there is to say.

```rust
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
}
```

```text
error: TLS handshake failed: error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed: self-signed certificate in certificate chain
hint: check `TlsConfig`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `identity_files` the certificate the server expects from this client.
```

Which failures have a hint is in
[diagnostics.md](../diagnostics.md#1-the-errors-hint).

## Checking and previewing a request

```rust
let call = client.create_aes_key(256).name("backups");
call.validate()?;                 // can it be sent on this connection?
println!("{}", call.preview()?);  // the message, as it would travel
call.send()?;
```

`validate` makes every check `send` makes and sends nothing; `preview`
returns the whole message as text, credentials included, without its
secrets ([what they check](../diagnostics.md#2-checking-and-seeing-a-request-before-sending-it)).

For a request built by hand, the one given to `Client::send` or
`Client::send_with`, the same two are `Client::validate_request` and
`Client::preview_request`, which take the same `CallOptions` as
`send_with` (the preview is written in the forms they say:
[profiles.md](../profiles.md)). A `Pool` and an `aio::Pool` have the same
two, `validate_request` and `preview_request`, in the version the pool
speaks: they need no connection, and neither open one nor wait for one.

## Tracing every exchange

```rust
let client = Client::builder("kms.example.com")
    .trace(|event| eprintln!("{event}"))
    .connect()?;
```

The function is given an `Event` as each thing happens: `Request`,
`Response` (with the time it took), `Reconnecting`, `Retrying` and `Failed`
(with the error and its hint). `to_string()` gives the event as text; a
program that logs with `log` or `tracing` calls its macro there, and the
library depends on neither. `client.set_trace(function)` sets it on a
client already connected.

The function must be `Send + Sync`: it is called on the thread that makes
the call, by every client of a pool, so it can be called from several
threads at once ([safety](safety.md#threads)). What a trace looks like, and
what it never shows, is in
[diagnostics.md](../diagnostics.md#3-a-trace-of-every-exchange).

## The message as it arrived

Every response keeps the message it was read from, byte for byte, in
`raw_ttlv`, `raw_json` or `raw_xml` (whichever the connection uses):
`raw_ttlv.bytes()`, `raw_json.text()`, `raw_xml.text()`. This one does have
the secrets, and is erased from memory when the response is dropped
([secrets.md](../secrets.md)).

`kmipkit::codec::xml::encode` of a tree gives the standard XML form with
everything in it. `Client::send_raw` (and `aio::Client::send_raw`, without
blocking) sends a request and gives the payload of its response as a tree,
unread, with every attribute where the server put it
([requests](requests.md#a-response-the-library-will-not-read)). Which of
these shows what, for each way an answer can fail, is in
[diagnostics.md](../diagnostics.md#4-the-message-as-it-arrived).

## An answer that cannot be read

The setting `keep_unread_answer` keeps the start of an answer that arrived
whole and cannot be read (TTLV that is not valid, `Error::Decode`; JSON or
XML that is not KMIP, `Error::DecodeText`) in the error, and
`Error::unread_answer` gives it:

```rust
use kmipkit::transport::Encoding;

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .encoding(Encoding::Json)
    .keep_unread_answer(4096)    // while diagnosing; off by default
    .connect()?;
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(answer) = error.unread_answer() {
        eprintln!("the server answered:\n{}", answer.text().as_str());
    }
}
```

What a server that answers with a tag KMIP does not have
(`kmipkit-test-server --unreadable`, [testing.md](../testing.md#the-fake-server))
makes it print:

```text
error: the response is not valid KMIP JSON: ResponseMessage: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
the server answered:
{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}
```

One call can ask for it alone (`client.get(&id).keep_unread_answer(4096)`),
a batch too, and a call can turn it off over the connection with 0. The
answer is an `UnreadAnswer`: at most the limit given, and never more than
`UnreadAnswer::MAX`, 1 MiB. A longer answer is kept truncated:
`is_truncated()` says so, `length()` is the whole answer's, and `text()`
ends with `[truncated: 4096 of 10000 bytes kept]`. `bytes()` is what
arrived; `text()` is it for a person, TTLV in hexadecimal, as a
`Secret<String>`. It is never in the error's `Display` or `Debug`, which
give its sizes only, and it is erased from memory with the error. Why it
is off by default, and what it does not cover, is in
[diagnostics.md](../diagnostics.md#5-an-answer-that-cannot-be-read).
