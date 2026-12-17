# 0014. The client reconnects; it repeats only what only reads

**Status:** Accepted · 2026-12-08

## Context

A client that fails for good when its connection drops, and a `Client` that
cannot be shared between threads, leave every program to write its own
reconnection, retry loop and pool. Those are easy to get wrong in the one
way that matters with a key manager: sending twice a request that the
server performed once already.

## Decision

- **Reconnecting is not optional.** A client made by the builder remembers
  how it connected and opens a new connection whenever it needs one. A
  client given a transport (`Client::over`) cannot, and does not try.
- **A request is sent again only if that cannot do twice what was asked
  once**: the operations that only read (*Get*, *Get Attributes*, *Get
  Attribute List*, *Locate*, *Check*, *Validate*, *Query*, *Discover
  Versions*), or any request when the failure was in opening the
  connection. Everything else returns the error
  (`Error::is_connection_failure`) and the program decides.
- The cryptographic operations are **not** in that list: each use counts
  against the key's *Usage Limits*, and part of a stream cannot be repeated.
- Only a failed or timed out connection is retried, never a refusal of the
  server. `Retry` says how many times and how long to wait; the default is
  once, at once.
- **`Transport: Send`**, so `Client: Send`. A `Pool` lends clients to
  threads; it is made from the same builder, opens connections lazily and
  never discards a client, because a client repairs its own connection.
- **These are settings of the client**, said once on the builder and never
  per request: `connection` (persistent, or opened and closed for each
  request), `retry`, `pool`, and the timeout of `TlsConfig`. A request says
  what to do; the client says how to reach the server.
- No dependency was added: the pool is a mutex and a condition variable.

## Consequences

- A program gets correct behaviour for an idle-closed connection without
  writing anything. Since 2026-12-17 the client looks at a kept connection
  before it writes, and opens another if the server closed it: before, only
  the requests that may be repeated survived it, and a *Create* or an
  *Encrypt* failed. A close in the moment between the look and the write is
  still the error of those.
- A transport that is not `Send` (one built on `Rc`) no longer compiles;
  the test doubles were changed to `Arc<Mutex<...>>`.
- The list of repeatable operations is one function, `is_repeatable`
  (`client/mod.rs`). An operation is added to it only if it changes nothing
  on the server, counts against nothing and has no stream.
- Idempotent retries of writes (a *Create* with a unique name and a
  *Locate* first) are left to the program, which knows its names.
