# 0024. An answer that cannot be read can be kept in the error, on request

**Status:** Accepted · 2026-12-09

## Context

When a server's answer arrives whole but cannot be read, TTLV that is not
valid (`Error::Decode`) or JSON or XML that is not KMIP in that encoding
(`Error::DecodeText`), nobody could see it:

- the trace is made from messages the library has read, with their secrets
  hidden ([diagnostics](../diagnostics.md#what-a-trace-never-shows)): there
  is no message to show;
- a raw send reads the message as any other call does until the payload,
  and fails the same way in the same encoding;
- the error says what is wrong and where (`ResponseMessage: unknown tag
  "NoSuchTag"`), never the answer itself.

The only way was to send the same request over TTLV, which a server may not
answer the same way, or to capture the traffic outside the library. But the
answer is the server's message as it arrived: it can hold keys, passwords
and plaintext, and nothing in it says which bytes are secret.

## Decision

- **A setting keeps the start of such an answer in the error**:
  `keep_unread_answer(bytes)`, the most bytes kept. It is **off by
  default**: what it keeps is a secret as far as the library can tell, and
  [decision 0011](0011-erase-secrets-with-zeroize.md) and the traces keep
  secrets out of what a program holds or prints unless it asks.
- **It is a setting like those of [decision 0022](0022-server-profiles-and-settings-precedence.md)**:
  in `Settings`, on the builder, on a call, a batch and `CallOptions`, the
  most specific first, so that one call can ask for it alone, and a call
  can turn it off over the connection (0). It is not a point where servers
  differ, and **no profile sets it**: keeping secrets in errors is a
  decision of whoever diagnoses a server, never a property of the server.
  The generator of profiles does not know it.
- **It is capped**: the limit given, and never more than 1 MiB
  (`UnreadAnswer::MAX`, `KMIP_UNREAD_ANSWER_MAX`). A longer answer is kept
  truncated; the kept bytes are exactly the start of what arrived, and the
  marker is outside them: the whole length, `is_truncated`, and a last line
  `[truncated: n of m bytes kept]` in the text made for a person.
- **TTLV that cannot be decoded is kept too**, as bytes, and as
  hexadecimal in the text. It starts like a KMIP message (what does not is
  refused before, as framing) and then is not TTLV: an item type TTLV
  does not have, a length that does not fit, a server that writes an
  extension of its own wrong. The error gives only an offset; the bytes
  around it say what the server wrote. The trace cannot show them either.
  One setting covers both encodings: a program diagnosing a server does
  not know beforehand which failure it will meet.
- **Only an accessor gives it**: `Error::unread_answer` in Rust, the four
  `kmip_error_unread_answer*` functions in C, the exception's or error's
  own in each binding. The error's `Display` and `Debug`, its hint, a
  trace and the C message never show it; `Debug` gives its sizes. The
  library's copy is erased when the error is dropped or freed.
- **What is kept is what could not be decoded.** An answer that gives a
  tree but is not a valid response (`Error::InvalidResponse`) is already in
  the trace and in a raw send. What a transport refuses before the answer
  is whole (a length beyond the limit, an HTTP status other than 200) is
  not an answer, and is not kept. A request of the server that cannot be
  read (`Client::serve`, a listener) is not kept either: the setting is a
  client's.

## Consequences

- `Error::Decode` becomes a structure, `Decode { error, answer }`, and
  `Error::DecodeText` and `transport::Error::DecodeText` gain `answer`: a
  breaking change, allowed while the version is 0.x and nothing is
  released, and listed in the changelog.
- The transports put the start of an answer they could not read (up to
  1 MiB) in `transport::Error::DecodeText`; the client erases it at once
  unless the call keeps it. A transport of a program's own can do the same
  with `UnreadAnswer::new`.
- The C ABI gains `keep_unread_answer` at the end of `kmip_options`,
  `kmip_call` and `kmip_settings` (an `int64_t`: 0 says nothing, negative
  keeps nothing), four functions of `kmip_error` and
  `KMIP_UNREAD_ANSWER_MAX`, and keeps `KMIP_ABI_VERSION` 1: a structure
  sized by its first field reads 0, "not given", for what an older program
  does not have.
- Every binding has the setting and the accessor
  ([parity](0020-the-bindings.md)); `kmipkit-test-server --unreadable` is
  the server their tests send to.
- The hints of `Decode` and `DecodeText` name the setting.
