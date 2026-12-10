# Connections: reconnecting, retries, pools and threads

What the client does about the connection, so that programs do not have
to: it opens it again when it is lost, sends again what is safe to send
again and nothing else, and shares a few connections among many threads.
All of it is the same in every language; the code here is Rust. The reasons
are in [decision 0014](decisions/0014-connections-reconnect-retry-pool.md).

| To know | Read |
|---|---|
| Whether a client can be shared between threads | [One client, one connection](#one-client-one-connection), [A pool for several threads](#a-pool-for-several-threads) |
| What happens when the server closes an idle connection | [A lost connection is opened again](#a-lost-connection-is-opened-again) |
| Whether a request can be performed twice by a retry | [What is sent again, and what is not](#what-is-sent-again-and-what-is-not) |
| How long a call can wait | [Timeouts](#timeouts) |
| How to use it from `async` code | [From asynchronous code](#from-asynchronous-code) |

## One client, one connection

A client is one connection and serves one request at a time. It can be
handed from one thread to another, but two threads cannot use it at once;
to use the server from several threads at once, use a
[pool](#a-pool-for-several-threads). In Rust the compiler holds this: every
call takes `&mut self`, and `Client` is `Send`
([what is safe](rust/safety.md#threads)).

Everything on this page is a setting of the client, said once on
`Client::builder` and the same for every request:

| Setting | Says | Default |
|---|---|---|
| `.connection(Connection::...)` | Whether the connection stays open between requests (`Persistent`) or one is opened and closed for each (`PerRequest`). | `Persistent` |
| `.retry(Retry::...)` | Whether, how many times and how far apart a request is sent again when the connection fails. | once, at once |
| `.pool(size)` | How many connections (and so how many requests at once) the threads of the program share. | no pool: one client |
| `.timeout(...)`, `.connect_timeout(...)`, `.exchange_timeout(...)` | How long to wait for the server: each read and write, opening the connection, and a whole exchange ([timeouts](#timeouts)). | 30 seconds; opening, the same; a whole exchange, no bound |

## Persistent, or one connection per request

By default a client keeps its connection open: one TLS handshake serves
every request. With `.connection(Connection::PerRequest)` it opens a
connection for each message and closes it when the response arrives, so
nothing stays open while the program is idle. That costs a handshake per
request; it is for servers or networks that do not keep idle connections,
and for programs that talk to the server rarely.

Retries work the same either way. A pool of per-request clients keeps
nothing open and still limits how many requests are in flight.
`Client::serve`, which answers the server's own requests, needs a
persistent connection.

## A lost connection is opened again

Servers close connections that stay idle, and networks drop them. A client
made by `Client::builder(...).connect()` remembers how it connected: when an
exchange fails, it discards the connection and **the next request opens a
new one**, speaking the KMIP version agreed the first time. A client is
never left unusable.

A client made with `Client::over(transport, version)` was given its
transport and cannot open another: it reconnects nothing and repeats
nothing. When an exchange fails in a way that leaves the connection in an
unknown state (a timeout, a broken connection, an answer that is not
KMIP), it drops the transport, which closes it, so that a late answer is
never read as the answer to the next request; every call after that fails
with a connection error, without sending anything. Make a new client over
a new transport then. The same holds for a transport of your own in every
binding (C `kmip_client_over`, whose `close` is called then; Java
`Client.over`; Python `Client.over`; Go `kmipkit.Over`).

## Connecting to a server that is not ready

`retry` covers the requests of a client that is connected. Connecting
itself (`connect()`, and a pool when it opens a connection) tries once by
default: if nothing listens yet, or the TLS handshake fails, the error is
returned at once. A server that has just started may accept TCP
connections before its TLS is ready, and a program started with its
server, or one that connects while the server restarts, says how long to
keep trying:

```rust
use std::time::Duration;
use kmipkit::client::Retry;

let client = Client::builder("kms.example.com")
    .tls(tls)
    .connect_retry(Retry::times(5).delay(Duration::from_millis(500))) // 0.5, 1, 2, 4, 8 s
    .connect()?;
```

What is tried again: a failure to open the TCP connection, a failed TLS
handshake, and a connection lost while the version of KMIP is agreed.
What is not: an answer of the server, a setting that cannot be used, a
file that cannot be read. Each attempt is an `Event::Retrying` of the
trace. A handshake refused for a certificate fails the same way every
time, so a long `connect_retry` only delays that error: that is why it is
not on by default. Every binding has it: `kmip_options.connect_retry` in
C, `ClientOptions.connectRetry` in Java, `Options.connect_retry` in
Python, `Options.ConnectRetry` in Go.

## Closing

There is nothing to call: a client closes its connection when the program
lets go of it (in Rust, when it is dropped; each other language's guide
says what its `close` is).

A connection the client closes (a client dropped, a connection per request,
an HTTPS response that says `Connection: close`) is closed as TLS asks:
the client says so first (`close_notify`), without waiting for the server's
answer. A server that closes without saying so, as many do, is understood
all the same: it is the end of the connection, not an error of its own,
whichever version of OpenSSL the program is built with.

One exception: an asynchronous client that is dropped closes its socket
without the TLS notice, because a drop cannot wait for a write. It sends
the notice when it closes a connection itself (one connection per request,
or after an error). A server sees the connection end either way.

An asynchronous transport of your own closes in order by implementing
`AsyncTransport::close`; the ones of the library do.

## What is sent again, and what is not

When the connection fails or times out during an exchange, the request may
or may not have reached the server. Whether the client sends it again
depends on whether doing it twice could differ from doing it once:

| Request | After a lost connection |
|---|---|
| *Get*, *Get Attributes*, *Get Attribute List*, *Locate*, *Check*, *Validate*, *Query*, *Discover Versions* (and a batch of only these) | Sent again, as many times as `Retry` says. |
| Any request, when the failure was in **opening** the connection | Sent again: nothing had been sent. |
| Everything else (*Create*, *Register*, *Activate*, *Destroy*, *Encrypt*, *Sign*...) | **Not sent again.** The call returns the error. |

The third row is deliberate: a *Create* whose answer was lost may have made
a key, and a second one would make another. The cryptographic operations
change no object, but each use counts against the *Usage Limits* of the
key, and one that is part of a stream cannot be repeated. The program knows
what is safe; the library does not guess:

```rust
match client.create_aes_key(256).name("backups").send() {
    Err(error) if error.is_connection_failure() => {
        // Was it created? The name tells.
        let found = client.locate().name("backups").send()?;
        // ...
    }
    other => { other?; }
}
```

Only a failed connection is ever retried, never an answer of the server.

`ClientBuilder::retry` sets the policy; the default is one repetition, at
once, which covers the usual case of a connection closed while idle.

```rust
use std::time::Duration;
use kmipkit::client::Retry;

Client::builder("kms.example.com")
    .retry(Retry::times(3).delay(Duration::from_millis(100))) // 100, 200, 400 ms
    // .retry(Retry::never())
    .connect()?;
```

The wait doubles each time up to 30 seconds; `Retry::backoff` and
`Retry::max_delay` change both. A program for which repeating some other
operation is harmless says so, and the third row no longer applies to it:

```rust
use kmipkit::spec::Operation;

let retry = Retry::times(3).also([Operation::Encrypt, Operation::Decrypt]);
```

## Timeouts

There are three. The first two bound one wait each, not a whole call;
the third bounds a whole exchange:

| Setting | Bounds | Default |
|---|---|---|
| `timeout` | Each read and each write on the connection: the TLS handshake, writing a request, each part of reading its response (over HTTPS too). Opening the connection as well, unless `connect_timeout` is set. | 30 seconds; `None` waits for ever |
| `connect_timeout` | Opening the TCP connection: each address the host resolves to is given this long. Then `timeout` applies. | The `timeout` |
| `exchange_timeout` | One exchange in all: writing a request and reading its whole response. A server that answers a few bytes at a time keeps each read within `timeout`, and can stretch a call as long as it likes without this. Opening the connection is not part of it. | `None`: no bound |

**Which counts.** All three are settings of `ClientBuilder` and also of
`TlsConfig`: the same three, so a transport made on its own has them. On a
builder, what the builder is told counts over what its `TlsConfig` says,
whichever is called first; what the builder is not told comes from the
`TlsConfig`, and what neither is told is the default. In the bindings they
are one setting each, the builder's: C `timeout_ms`, `connect_timeout_ms`
and `exchange_timeout_ms` of `kmip_options`, Java `ClientOptions.timeout`,
`connectTimeout` and `exchangeTimeout`, Python `Options.timeout_ms`,
`connect_timeout_ms` and `exchange_timeout_ms`, Go `Options.Timeout`,
`ConnectTimeout` and `ExchangeTimeout`.

A request that times out, `exchange_timeout` included, is a connection
failure like any other (kind `Timeout`): the connection is discarded, and
the request is sent again only if [the table above](#what-is-sent-again-and-what-is-not)
says so. A call can therefore take longer than one timeout: opening
the connection, writing and reading are separate waits, and a repetition
starts again. `pool_wait`, how long `pool.get()` waits for a free
connection, is a third wait, before any of these.

Every setting of the client, its default and when to change it is in
[configuration.md](configuration.md).

## A pool for several threads

`ClientBuilder::pool(size)` gives a `Pool`: up to `size` connections, opened
when first needed and lent to whichever thread asks. Clones of a pool share
its connections, and it is `Send + Sync`.

```rust
let pool = Client::builder("kms.example.com").tls(tls).pool(8);

// In each thread, or for each request a service handles:
let mut client = pool.get()?;      // waits if the eight are in use
client.encrypt(&key, data).send()?;
// The connection goes back to the pool when `client` is dropped.
```

- `get` waits for a connection; `try_get` returns `None` instead.
  `ClientBuilder::pool_wait` bounds the wait: past it, `get` fails with
  `Error::PoolTimeout`.
- The first connection agrees the KMIP version with the server; the others
  speak it without asking.
- A client whose connection fails is not thrown away: it reconnects by
  itself when next used.
- Hold a client for one unit of work, not for the life of a thread, or the
  other threads wait.

[`crates/kmipkit/examples/pool.rs`](../crates/kmipkit/examples/pool.rs) is a
complete program.

## From asynchronous code

On tokio, with the feature `tokio`, there is a second client that does not
block a thread while a request is in flight, `kmipkit::aio::Client`
([decision 0015](decisions/0015-async-is-a-second-client.md)):

```toml
kmipkit = { git = "https://github.com/NeverWe1come/KMIPKit", features = ["tokio"] }
```

(The crate is not on crates.io yet, so it is taken from the repository, or
from a clone by path: [install](rust.md#install).)

```rust
let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .connect_async()            // instead of connect()
    .await?;
let created = client.create_aes_key(256).name("backups").send().await?;
```

It is the same client with `.await` after `send()`. Everything on this page
holds for it, because it is the same code: the builder and its options,
reconnection, what `Retry` repeats and what it never does, connections per
request, the trace. What differs:

| | Synchronous | Asynchronous |
|---|---|---|
| Connecting | `.connect()` | `.connect_async().await` |
| Pool | `.pool(n)`, `pool.get()` | `.pool_async(n)`, `pool.get().await`: waiting for a connection does not block a thread |
| Waiting before a retry | sleeps the thread | sleeps the task |
| Timeout (`timeout`, the builder's or `TlsConfig`'s) | of each read and write on the socket | of each step: connecting, the handshake, writing a request, each part of reading its response |
| A transport of your own | `Transport`, `Client::over` | `aio::AsyncTransport`, `aio::Client::over` |
| The payload unread (`send_raw`) | `client.send_raw(&request, &options)` | `client.send_raw(&request, &options).await`, with the same guarantee ([profiles](profiles.md#what-a-raw-send-gives)) |
| Answering the server's requests (`serve`, `s2c`) | yes | not yet |

A client serves one request at a time; tasks that talk to the server at once
share an `aio::Pool`.

**Cancelling a call drops its connection.** Dropping the future of a call
before it ends (in a `select!`, or with a timeout around it) abandons the
exchange half way. The connection goes with it: it is closed, never handed
to the next call, so a late answer to the abandoned request cannot be read
as the answer to another. A client made by the builder opens another
connection for its next call; one made with `aio::Client::over` cannot,
and its next calls fail with a connection error. A client of an
`aio::Pool` goes back to the pool without a connection, and opens one when
next lent. Whether the server performed the abandoned request is not
known, as with any lost connection.

[`crates/kmipkit/examples/async_pool.rs`](../crates/kmipkit/examples/async_pool.rs)
is a complete program.

On another runtime, or without the feature, the synchronous client works
from asynchronous code on the runtime's threads for blocking work, with a
`Pool` sized for the requests in flight:

```rust
let pool = pool.clone();
let created = tokio::task::spawn_blocking(move || {
    let mut client = pool.get()?;
    client.create_aes_key(256).send()
})
.await
.expect("the task ran")?;
```

## Tests

For whoever changes this code: `crates/kmipkit/tests/connection.rs` runs all of this over real TLS on the
loopback interface, against a server that closes its connections, and
`crates/kmipkit/tests/aio.rs` does the same with the asynchronous client.
