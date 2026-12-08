# 0015. Async is a second client over the same core

**Status:** Accepted · 2026-12-08 · Implemented the same day (see the end)

## Context

The client is synchronous, and
[decision 0007](0007-synchronous-first-io-free-core.md) left an asynchronous
one for later, saying only that it would reuse the I/O-free core. Most network services in Rust are asynchronous, and a
blocking client costs them a thread per request in flight. Async is not
needed yet, but adding it later must not break the programs written against
the synchronous API, so the shape is decided now.

What makes it cheap: nothing below `transport` does I/O. `ttlv`, `codec` and
`protocol` turn values into bytes and back; `Client::round_trip` is already
three steps: prepare the message (pure), carry the bytes (I/O), interpret
the answer (pure).

## Decision

- **The synchronous client stays as it is and stays the default.** Async is
  added beside it, never instead of it.
- **Async is a second client, `kmipkit::aio::Client`, behind a cargo feature
  (`tokio`) that is off by default.** Without the feature the crate has no
  asynchronous dependency. The feature brings `tokio` and `tokio-openssl`:
  the same TLS as the synchronous client.
- **The same calls.** `client.create_aes_key(256).name("x").send().await`.
  To share the methods that refine a request instead of writing them twice,
  `Call<'c, O>` gains a type parameter for the client with a default,
  `Call<'c, O, C = Client>`: code that names `Call<'_, O>` keeps compiling.
  The methods that start a call move behind a macro that emits them for
  both clients.
- **The same everything else**: requests, responses, `Error`, `Retry`,
  `Event`, the builder's options. The asynchronous client replaces only the
  step that carries bytes, with an `AsyncTransport` trait, and the pool,
  whose waiting must not block a thread.
- **Rules that hold from now on**, so that this stays possible:
  1. No method of `Call` other than `send`, `validate` and `preview` may
     touch the client.
  2. Everything that decides what to send or what an answer means lives in
     pure functions (`message`, `checked`, `result`, `is_repeatable`), not
     inside the code that does I/O.
  3. `Transport` and everything a client owns are `Send`.
  4. `Error` and `Event` are `#[non_exhaustive]`: variants can be added.
- No other runtime is planned. A program on another runtime, or one that
  does not want the feature, uses the synchronous client on the runtime's
  blocking threads with a `Pool` ([connections.md](../connections.md)),
  which works today.

## Consequences

- Nothing changes for today's users, now or when async arrives.
- Until then, asynchronous programs pay a blocking thread per request in
  flight, bounded by the size of the pool.
- The asynchronous client will need its own tests of the I/O step; the
  tests of requests and responses are shared, because that code is.

## Alternatives considered

- **Making the one client async and offering a blocking wrapper.** Forces
  a runtime on everybody and breaks the current API.
- **A separate crate (`kmipkit-tokio`).** It would need the crate's private
  pieces made public; a feature keeps them private.
- **Generating both from one source (`maybe-async`).** One more macro
  between the reader and the code, in a library meant to be auditable.

## As implemented

- `kmipkit::aio::{Client, Pool, PooledClient}` and the transports
  `AsyncTlsTransport` and `AsyncHttpsTransport`, behind the feature `tokio`
  (`tokio` and `tokio-openssl`). `ClientBuilder::connect_async` and
  `pool_async` start them from the same builder.
- What a client is apart from its connection moved to `client::core::Core`,
  which both clients own: the message of a request, the checks before
  sending, encoding and decoding, what an answer means, when a failed
  exchange is repeated, and the negotiation of the version. The two clients
  differ in `carry` (the exchange with retries) and nothing else.
- `Call<'c, O, C = Client>` and `Batch<'c, C = Client>`. The methods that
  start a call are declared once, by the macro `for_both_clients!`; the
  methods that refine one are generic in the client.
- The transports share with the synchronous ones everything but reading and
  writing: the TLS session (`TlsConfig`), the encodings, where a JSON or XML
  document ends, the head of the HTTP request and the meaning of the
  response's headers.
- Not done: answering the server's requests (`serve`, `s2c`) from the
  asynchronous client.
- `AsyncTransport::exchange_keeping_text` returns a boxed future, so that a
  client can own any transport (`Box<dyn AsyncTransport>`) as the
  synchronous one does: one small allocation per exchange.
