# Configuration

The library decides nothing for a program that the program cannot change.
Everything that is the client's to decide (how long to wait, whether to try
again, how many connections to keep) has a default meant to be reasonable
for most programs, and a setting. This page lists them all.

They are set where the client is made, once, on `Client::builder(host)`; the
calls (`create_aes_key`, `get`...) have no settings of this kind. The
asynchronous client (`connect_async`, `pool_async`) takes the same builder,
and every setting means the same for it.

```rust
use std::time::Duration;
use kmipkit::Client;
use kmipkit::client::{Connection, Retry};
use kmipkit::spec::Operation;

let pool = Client::builder("kms.example.com")
    .tls(tls)
    .timeout(Some(Duration::from_secs(10)))
    .connect_timeout(Some(Duration::from_secs(2)))
    .retry(
        Retry::times(4)
            .delay(Duration::from_millis(100))
            .max_delay(Duration::from_secs(2))
            .also([Operation::Encrypt]),
    )
    .connection(Connection::Persistent)
    .pool_wait(Some(Duration::from_secs(5)))
    .pool(8);
```

## Waiting

| Setting | Default | What it decides |
|---|---|---|
| `.timeout(Some(d))` / `None` | 30 seconds | How long to wait for each read and write on the connection. `None` waits for ever. |
| `.connect_timeout(Some(d))` / `None` | the timeout | How long to wait for the connection to open, when that is not the same: usually less, to find out soon that a server is not there. |
| `.pool_wait(Some(d))` / `None` | `None`: for as long as it takes | How long `pool.get()` waits when every connection is in use, before failing with `Error::PoolTimeout`. |

`TlsConfig::timeout` and `TlsConfig::connect_timeout` are the same two
settings, for a transport used on its own; on a builder, what the builder is
told counts, whichever is called first.

## Trying again

| Setting | Default | What it decides |
|---|---|---|
| `.retry(Retry::times(n))` | 1 | How many more times a request is sent when the connection fails. `Retry::never()` is 0. |
| `Retry::delay(d)` | none | The wait before the first repetition. |
| `Retry::backoff(factor)` | 2 | How the wait grows: each is `factor` times the one before. 1 waits the same every time. |
| `Retry::max_delay(d)` | 30 seconds | The longest wait, however much it has grown. |
| `Retry::also([operations])` | none | Operations sent again besides those that only read. |

What is sent again by default, and why nothing else is, is in
[connections.md](connections.md#what-is-sent-again-and-what-is-not). `Retry::also`
is for a program that knows that repeating an operation is harmless *for
it*: the library cannot know, so it does not assume it.

## Connections

| Setting | Default | What it decides |
|---|---|---|
| `.connection(Connection::...)` | `Persistent` | Whether the connection stays open between requests or one is opened and closed for each (`PerRequest`). |
| `.pool(size)` / `.pool_async(size)` | no pool: one client, one connection | The most connections open, and so the most requests in flight, at once. |
| `.port(n)` | 5696 | The server's port. |
| `.https()` / `.https_path(path)` | straight over TLS; `/kmip` | Whether messages travel as HTTPS requests, and to which path. |
| `.encoding(Encoding::...)` | `Ttlv` | TTLV, JSON or XML. |

## What is accepted

| Setting | Default | What it decides |
|---|---|---|
| `.versions([...])` | 2.0, 2.1 and 3.0 | The KMIP versions the client may agree on with the server: the newest both have. |
| `.version(v)` | agreed with the server | One KMIP version, without asking. |
| `.limits(Limits { max_message_size, max_depth })` | 16 MiB, 64 levels | The largest and most deeply nested response read. |
| `TlsConfig::minimum_version(TlsVersion::...)` | TLS 1.2 | The oldest TLS accepted. KMIP allows none older, so none is offered. |
| `TlsConfig::cipher_list` / `cipher_suites` | OpenSSL's | The TLS 1.2 cipher suites and the TLS 1.3 ones. |
| `TlsConfig::ca_file`, `server_name`, `insecure_skip_verification` | the system's authorities; the host; verify | How the server's certificate is verified. |

## How the library behaves with a server

These are off by default because the default is what KMIP says
([interop.md](interop.md#standard-first-flexible-on-request)):
`.enumeration_names(..)`, `.unreadable_attributes(..)`, `.extension_names(..)`
and `.vendor(..)`.

## What it tells

| Setting | Default | What it decides |
|---|---|---|
| `.trace(function)` | nothing | Who is told about every exchange, reconnection and retry ([diagnostics.md](diagnostics.md)). |

## What is not a setting

Not everything fixed is a decision of the client's:

- **What KMIP fixes.** The headers of an HTTPS request, the layout of a
  message, that TLS is 1.2 or later.
- **What protects the client from a broken server and no program needs to
  tune.** A line of an HTTP response longer than 8 KiB, or more than 100
  headers, is refused.
- **`TCP_NODELAY`**, always on: a KMIP request is one small write that must
  leave at once.

If you need one of these changed, that is a reason to open an issue, not to
fork: the rule is that a decision of the client's is a setting
([decision 0017](decisions/0017-client-decisions-are-settings.md)).

## Tests

`crates/kmipkit/tests/settings.rs` checks every default listed here that can
be observed, and that each setting changes what it says, for both clients.
