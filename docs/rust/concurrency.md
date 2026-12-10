# Threads, pools and asynchronous code

Part of the [Rust guide](../rust.md). How to use a server from several
threads or tasks, and from `async` code. What happens to the connection
itself (reconnecting, retries, what is sent again) is the same in every
language and is in [connections.md](../connections.md); which types are
`Send` and `Sync`, and what cancelling a future does, is in
[safety](safety.md). The programs are
[`pool.rs`](../../crates/kmipkit/examples/pool.rs) and
[`async_pool.rs`](../../crates/kmipkit/examples/async_pool.rs).

| | What it is | Shared by threads or tasks | While a request waits |
|---|---|---|---|
| `Client` | One connection | no: one at a time, every call takes `&mut self`; it can be moved to another thread | the thread is blocked |
| `client::Pool` | Up to *n* connections, lent one at a time | yes: up to *n* at once; clones are the same pool | the thread that sent it is blocked |
| `aio::Client` | One connection, with the feature `tokio` | no: one at a time, as `Client` | the task waits; no thread is blocked |
| `aio::Pool` | Up to *n* connections for tasks | yes: up to *n* at once | the task waits; no thread is blocked |

## One client, one connection

A client is one connection and serves one request at a time. It can be
handed from one thread to another, but two threads cannot use it at once:
the compiler holds this, because every call takes `&mut self` and `Client`
is `Send` ([what is safe](safety.md#threads)). To use the server from
several threads at once, use a [pool](#a-pool-for-several-threads), not a
`Mutex<Client>`.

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
- What holds for every pool, in every language (the first connection
  agrees the version, a broken connection is opened again, a client is
  held for one unit of work) is in
  [connections.md](../connections.md#a-pool-for-several-threads).

[`crates/kmipkit/examples/pool.rs`](../../crates/kmipkit/examples/pool.rs) is a
complete program.

## Asynchronous code

On tokio, with the feature `tokio`, there is a second client that does not
block a thread while a request is in flight, `kmipkit::aio::Client`
([decision 0015](../decisions/0015-async-is-a-second-client.md)):

```toml
kmipkit = { git = "https://github.com/NeverWe1come/KMIPKit", features = ["tokio"] }
```

(The crate is not on crates.io yet, so it is taken from the repository, or
from a clone by path: [installation](install.md#the-tokio-feature).)

```rust
let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .connect_async()            // instead of connect()
    .await?;
let created = client.create_aes_key(256).name("backups").send().await?;
```

It is the same client with `.await` after `send()`. Everything in
[connections.md](../connections.md) holds for it, because it is the same
code: the builder and its options, reconnection, what `Retry` repeats and
what it never does, connections per request, the trace. What differs:

| | Synchronous | Asynchronous |
|---|---|---|
| Connecting | `.connect()` | `.connect_async().await` |
| Pool | `.pool(n)`, `pool.get()` | `.pool_async(n)`, `pool.get().await`: waiting for a connection does not block a thread |
| Waiting before a retry | sleeps the thread | sleeps the task |
| Timeout (`timeout`, the builder's or `TlsConfig`'s) | of each read and write on the socket | of each step: connecting, the handshake, writing a request, each part of reading its response |
| A transport of your own | `Transport`, `Client::over` | `aio::AsyncTransport`, `aio::Client::over` |
| The payload unread (`send_raw`) | `client.send_raw(&request, &options)` | `client.send_raw(&request, &options).await`, with the same guarantee ([profiles](../profiles.md#what-a-raw-send-gives)) |
| Answering the server's requests (`serve`, `s2c`) | yes | not yet |

A client serves one request at a time; tasks that talk to the server at once
share an `aio::Pool`.

### Cancelling a call

**Cancelling a call drops its connection.** Dropping the future of a call
before it ends (in a `select!`, or with a timeout around it) abandons the
exchange half way. The connection goes with it: it is closed, never handed
to the next call, so a late answer to the abandoned request cannot be read
as the answer to another. A client made by the builder opens another
connection for its next call; one made with `aio::Client::over` cannot,
and its next calls fail with a connection error. A client of an
`aio::Pool` goes back to the pool without a connection, and opens one when
next lent. Whether the server performed the abandoned request is not
known, as with any lost connection ([safety](safety.md#cancelling-an-asynchronous-call)).

[`crates/kmipkit/examples/async_pool.rs`](../../crates/kmipkit/examples/async_pool.rs)
is a complete program.

### Other runtimes, or no `tokio` feature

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

Do not call the synchronous client on a runtime thread: it blocks that
thread for as long as the request takes.
