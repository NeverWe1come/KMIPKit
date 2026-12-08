# Connections: reconnecting, retries, pools and threads

What the client does about the connection, so that programs do not have to.
The reasons are in
[decision 0014](decisions/0014-connections-reconnect-retry-pool.md).

## One client, one connection

A `Client` is one connection and serves one request at a time (`&mut self`).
It can be moved to another thread (`Client: Send`); to use the server from
several threads at once, use a [pool](#a-pool-for-several-threads).

Everything on this page is a setting of the client, said once on
`Client::builder` and the same for every request:

| Setting | Says | Default |
|---|---|---|
| `.connection(Connection::...)` | Whether the connection stays open between requests (`Persistent`) or one is opened and closed for each (`PerRequest`). | `Persistent` |
| `.retry(Retry::...)` | Whether, how many times and how far apart a request is sent again when the connection fails. | once, at once |
| `.pool(size)` | How many connections (and so how many requests at once) the threads of the program share. | no pool: one client |
| `.tls(TlsConfig::new().timeout(...))` | How long to wait for the server. | 30 seconds |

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
transport and cannot open another: it reconnects nothing.

## Closing

A connection the client closes (a client dropped, a connection per request,
an HTTPS response that says `Connection: close`) is closed as TLS asks:
the client says so first (`close_notify`), without waiting for the server's
answer. A server that closes without saying so, as many do, is understood
all the same: it is the end of the connection, not an error of its own,
whichever version of OpenSSL the program is built with.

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

`ClientBuilder::timeout` (30 seconds unless told otherwise; `None` waits
for ever) bounds every read and write, and connecting too unless
`connect_timeout` gives that its own, usually shorter, time. A request that
times out is a connection failure like any other: the connection is
discarded, and the request is sent again only if the table above says so.

Every setting of the client and its default is in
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

`crates/kmipkit/examples/pool.rs` is a complete program.

## From asynchronous code

On tokio, with the feature `tokio`, there is a second client that does not
block a thread while a request is in flight, `kmipkit::aio::Client`
([decision 0015](decisions/0015-async-is-a-second-client.md)):

```toml
kmipkit = { version = "0.1", features = ["tokio"] }
```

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
| Timeout (`TlsConfig::timeout`) | of each read and write on the socket | of each step: connecting, the handshake, writing a request, each part of reading its response |
| A transport of your own | `Transport`, `Client::over` | `aio::AsyncTransport`, `aio::Client::over` |
| Answering the server's requests (`serve`, `s2c`) | yes | not yet |

A client serves one request at a time; tasks that talk to the server at once
share an `aio::Pool`. Dropping the future of a call before it ends (in a
`select!`, or with a timeout around it) abandons the exchange half way: the
client opens another connection for its next call, and whether the server
performed the abandoned request is not known, as with any lost connection.

`crates/kmipkit/examples/async_pool.rs` is a complete program.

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

`crates/kmipkit/tests/connection.rs` runs all of this over real TLS on the
loopback interface, against a server that closes its connections, and
`crates/kmipkit/tests/aio.rs` does the same with the asynchronous client.
