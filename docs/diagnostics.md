# Diagnostics: finding out why something does not work

Six tools, from the cheapest to the most detailed. They are the same in
every language; each language's diagnostics page shows them in its code
([Rust](rust/diagnostics.md), [C](c/diagnostics.md),
[Java](java/diagnostics.md), [Python](python/diagnostics.md),
[Go](go/diagnostics.md)), and each language has a `diagnostics` example
that uses them.

| To find out | Use |
|---|---|
| What sort of failure it is, and what a program should do | [Error kinds](#error-kinds) |
| What may fix it | [Hints](#hints) |
| Whether a request is valid, and what would be sent, without a server | [Checking and previewing a request](#checking-and-previewing-a-request) |
| What was sent and what came back | [A trace](#tracing-every-exchange) |
| The exact bytes the server sent | [The raw message](#the-raw-message) |
| What the server sent, when it cannot be read at all | [An answer that cannot be read](#an-answer-that-cannot-be-read) |

The errors met first when starting, with what each looks like and its cure,
are in each language's troubleshooting page
([Rust](rust/troubleshooting.md), [C](c/troubleshooting.md),
[Java](java/troubleshooting.md), [Python](python/troubleshooting.md),
[Go](go/troubleshooting.md)).

## Error kinds

Every error says which of thirteen kinds it is (in Rust `Error::kind()`;
each language's errors page names its own): what a program decides by
before, or instead of, looking inside the error.

| Number | Kind | What happened | Was anything sent? | What to do |
|---|---|---|---|---|
| 1 | `Configuration` | A setting cannot be used: an unreadable certificate, a refused cipher list. | No. | Fix the setting; trying again changes nothing. |
| 2 | `Connection` | The connection could not be opened, or was lost. | Perhaps. | The server or the network may be down: try later. If the request changes something, find out whether it was done before sending it again. |
| 3 | `Timeout` | The server did not answer in the time allowed. For a listener: no server connected within the accept timeout (5 minutes by default). | Perhaps; for a listener, no. | As for `Connection`. If it is the first request ever, check the port and the transport. A listener accepts again: its timeout is not a failure. |
| 4 | `Tls` | The TLS handshake failed. | No. | Check the certificates and the name of the server. |
| 5 | `InvalidRequest` | The request is not one KMIP allows in the connection's version, is too large, cannot be written in the connection's XML (a control character in a text), or uses what the declared product lacks. | No. | Change the request: it is a mistake of the program, or a server older than it was written for. |
| 6 | `InvalidResponse` | What the server answered is not a valid KMIP response: not TTLV, JSON or XML that arrived whole but is not KMIP, attributes not as KMIP defines them, a response about another object than the request named. | Yes: the server may have done it. | Not TTLV: check that the port is the server's KMIP port and the encoding is the one it speaks; a trace cannot show bytes that are not a message. Not KMIP: look at the message with a trace. A server that is not strict may need one of [these settings](configuration.md#server-compatibility) or its [profile](profiles.md); a raw send shows the payload as it arrived ([below](#the-raw-message)). |
| 7 | `Server` | The server refused or failed: the error has its *Result Reason* and message. | Yes. | Read the reason: it says whether the request, the object's state or the user's rights are at fault. |
| 8 | `Pending` | The server is doing it asynchronously: ask later (*Poll*). | Yes. | Not a failure. Keep the value in the error and poll. |
| 9 | `NotPerformed` | A request of a batch the server skipped because an earlier one failed. | Yes, and not done. | Deal with the request that failed; this one can be sent again. |
| 10 | `PoolTimeout` | Every connection of the pool was in use for too long. | No. | A larger pool, a longer wait, or clients given back sooner. |
| 11 | `NoCommonVersion` | The server speaks none of the client's KMIP versions. | Only *Discover Versions*. | The server is KMIP 1.x, or the client was limited to versions it lacks. |
| 12 | `Http` | The HTTPS request was not answered with a KMIP message: a status other than 200. | Perhaps. | Check the path and the port; a proxy or a gateway may have answered instead of the server. |
| 13 | `ListenerClosed` | A listener (a program that receives what a server sends) was closed, perhaps from another thread while `accept` waited. | No. | Stop accepting; bind a new listener to accept again. |

"Perhaps" is the case that needs care: the request may have reached the
server and been performed. The library never sends such a request again by
itself unless it only reads
([what is sent again](connections.md#what-is-sent-again-and-what-is-not)).
Every language asks it of an error in one call (in Rust
`error.kind().nothing_was_sent()`).

**The numbers are part of the interface.** A kind keeps its number in every
version of the library and in every language that uses it through C; a new
kind gets the next number; zero is never an error
([decision 0018](decisions/0018-errors-have-a-kind-with-a-number.md)).
A test in `client/kind.rs` is the list that must not change.

## Hints

An error says what happened. Its hint says, when the library can tell,
what may fix it: a setting to check, an option to turn on, a question to ask
the server. The hint names settings and methods as the program's language
spells them; each language's diagnostics page shows one. A server whose
certificate is not trusted gives this message, in every language:

```text
TLS handshake failed: error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed: self-signed certificate in certificate chain
```

The part that starts with `error:` is OpenSSL's, each of its errors as
OpenSSL's own `ERR_error_string` writes it (its code, its part, its
function, its reason), followed by what the error carries besides (`:SSL
alert number 116`) and, after a handshake, why the other end's certificate
was not accepted (`: self-signed certificate in certificate chain`). The
file and line of OpenSSL's source each error was raised at are left out:
they say nothing to whoever reads the message. The library writes this
text once, for every language.

A hint is advice for the person who writes or runs the program: it is
not part of the error's message, and there is none when the error says
all there is to say. Hints
exist for connection and TLS failures, HTTP and encoding failures, a JSON
or XML answer that cannot be read and TTLV that is not valid (what may
cause it, the profile of a server that writes names of its own, the
setting that keeps the answer in the error, and the raw send over TTLV to
see what the server answered: [below](#an-answer-that-cannot-be-read)), the server's
refusals whose *Result
Reason* suggests something, a refusal that sounds like a server that does
not read masks or enumeration values by name (`MaskNames::Number`,
`EnumerationNames::Hexadecimal`, and the profiles that set them), a
response with attributes that are not as KMIP defines them
(`Error::UnreadableAttributes`, which names them, and
`UnreadableAttributes::Keep`), a request in JSON or XML refused as
malformed on a connection without a profile (servers differ in the forms
they read), and a listener's accept timeout ("accept again") or closing
("stop accepting"). Every hint that names the profiles also says how to
ask the server which one it needs, `client.detect_profile()`
([profiles](profiles.md#detecting-the-profile-of-a-server)).

## Checking and previewing a request

Validating a request makes, without sending anything, every check that needs no
server: the request can be written in the KMIP version of the connection
(each field, attribute and enumeration value exists in it), it uses nothing
of a vendor that the declared product does not have, and it fits in a
message. Sending makes the same checks, so validating is never required:
it is for tests, and for knowing before the server that matters is at hand.

It does **not** know what a particular server supports or requires, and it
does not check the rules of each operation that the specification states in
prose (which fields go together). Those are the server's to enforce.

Previewing a request returns the whole message as text, credentials
included, without its secrets, written in the forms the call's settings
say ([profiles.md](profiles.md)).

Every language has both, for a request built by hand as well as for a
shortcut (in C, `kmip_request_validate` and `kmip_request_preview`). A pool
and an asynchronous pool have them too, in the version the pool speaks:
they need no connection, and neither open one nor wait for one.

## Tracing every exchange

A trace is a function of the program, given to the client, that is told
each thing as it happens: a request, a response (with the time it took), a
reconnection, a retry, and a failure (with the error and its hint). Each
event has a text form, below. The library logs nothing by itself: the
function decides where the events go, and the library depends on no
logging framework.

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

Each item is on a line of its own: a line break, a tab or another control
character in a text is written escaped (`\n`, `\t`, `\u{1b}`), and so a
backslash is `\\`, so that a value the server sent cannot start a line
that looks like another item in a log.

So a trace is safe to write to a log as far as key material goes. Names and
identifiers are in it; if those are sensitive for you, filter the events.

## The raw message

Every response keeps the message it was read from, byte for byte (in Rust
`raw_ttlv`, `raw_json` or `raw_xml`, whichever the connection uses). This
one does have the secrets, and is erased from memory when the response is
dropped ([secrets.md](secrets.md)).

For a response the library refuses to read once it has its tree (a field
KMIP does not define there, an attribute not as KMIP defines it), the trace
shows it (it is traced before it is interpreted), and a tree can be
written in the standard XML form with everything in it (in Rust
`kmipkit::codec::xml::encode`). A message that does not even give a tree, TTLV that is
not valid (`Error::Decode`) or JSON or XML that is not KMIP in that encoding
(`Error::DecodeText`: a name KMIP does not define, an answer in another KMIP
version), has no `Response` event: the trace has only the `Failed` one, and
the error says where in the message and what was found. A raw send in the
same encoding fails the same way. To see such an answer, keep it in the
error ([below](#an-answer-that-cannot-be-read)); over TTLV, which has no
names, the same request may also be read, and a raw send shows what the
server answered. A raw send (in Rust `Client::send_raw`, and
`aio::Client::send_raw` without blocking) sends a request and gives the
payload of its response as a tree, unread, with every attribute where the
server put it ([profiles](profiles.md#what-a-raw-send-gives), which names
it in every language; the asynchronous pools have it as well).

## An answer that cannot be read

An answer that arrived whole and cannot be read (TTLV that is not valid,
`Error::Decode`; JSON or XML that is not KMIP, `Error::DecodeText`) is
shown by none of the tools above. The setting `keep_unread_answer` keeps
its start in the error, which gives it to the program that asks (in Rust
`Error::unread_answer`). A program that prints the error and then that
answer, against a server that answers with a tag KMIP does not have
(`kmipkit-test-server --unreadable`, [testing.md](testing.md#the-fake-server)),
prints:

```text
error: the response is not valid KMIP JSON: ResponseMessage: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
the server answered:
{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}
```

- **Off by default, in every language**, and no profile turns it on. One
  call can ask for it alone, a batch too, and a call can turn it off over
  the connection with 0 ([configuration.md](configuration.md#tracing-and-diagnostics)).
- **Capped**: at most the limit given, and never more than 1 MiB. A longer
  answer is kept truncated, says so, and gives the whole answer's length;
  its text ends with `[truncated: 4096 of 10000 bytes kept]`.
- **Exact**: its bytes are what arrived; its text is them for a person,
  TTLV in hexadecimal.
- **Secret**: the answer is the server's message with every key, password
  and plaintext in it. It is never in the error's message or debug form
  (which give its sizes only), its hint, or the trace: only the accessor
  gives it, and the library's copy is erased from memory with the error
  ([secrets.md](secrets.md)). Do not write it to a log that others read.
- It covers what arrived and could not be decoded. An answer that gives a
  tree but is not a valid response (`Error::InvalidResponse`) is in the
  trace and in a raw send already; what a transport refuses before the
  answer is whole (`transport::Error::Framing`, an HTTP status other than
  200) is not kept.

In Rust it is the setting `keep_unread_answer` and `Error::unread_answer`
([Rust diagnostics](rust/diagnostics.md#an-answer-that-cannot-be-read)); in
C, `keep_unread_answer` of `kmip_options` and `kmip_call`, and
`kmip_error_unread_answer` and its like
([C errors](c/errors.md#an-answer-that-cannot-be-read)); each binding has
it on its exception or error (its errors page).

## For contributors

When you add an error or meet a failure whose cause took time to find, add
its hint in `Error::hint` (`client/mod.rs`) and a line to
`errors_say_what_may_fix_them` (`tests/client_calls.rs`).

The numbers of the kinds are held by a test in `client/kind.rs`; a new kind
is added at the end, there and in the table above.
