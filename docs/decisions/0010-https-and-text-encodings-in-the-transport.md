# 0010. HTTPS and the text encodings live in the transport

**Status:** Accepted · 2026-12-07

## Context

KMIP messages travel straight over TLS or as the body of an HTTPS `POST`, and
are written in TTLV, JSON or XML (KMIP profiles: *HTTPS Profiles*, *JSON
Profiles*, *XML Profiles*). That is six combinations, and none of them changes
what a message means.

## Decision

- `Transport::exchange` takes and returns **TTLV bytes**, whatever is written
  on the connection. A transport set to `Encoding::Json` or `Encoding::Xml`
  translates on the way out and back with `codec`. The client, the protocol
  layer and the tests' fake server never see anything but TTLV.
- HTTPS is **written here**, on the same OpenSSL stream as the TLS transport,
  not taken from an HTTP library. The profile needs one request shape
  (`POST`, `Content-Type`, `Content-Length`, `Cache-Control: no-cache`) and a
  response body; reading it takes about a hundred lines
  (`transport/https.rs`), including chunked bodies and servers that close the
  connection after each response.
- Straight over TLS, a JSON or XML message has no length prefix: it ends where
  its outermost object or element closes (`transport/encoding.rs`).

## Rationale

- An HTTP client library would be by far the largest dependency of the crate,
  and most of them bring their own TLS, which decision 0008 rules out.
- Translating in the transport costs one extra decode and encode per message
  with a text encoding, which is negligible next to the network, and keeps one
  code path for everything above it.

## Consequences

- No HTTP features beyond the profile: no redirects, proxies, compression or
  HTTP/2. A status other than 200 is `transport::Error::Http`.
- A request is never sent twice: if a kept-alive connection fails mid-exchange
  the error is returned, because the library cannot know whether the server
  performed the operation.
- Responses are bounded by `Limits::max_message_size` in every encoding, and
  the head of an HTTP response by fixed limits.
