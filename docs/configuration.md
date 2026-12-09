# Configuration

Every setting of a client: what it decides, its default, and when to change
it. The settings and their defaults are the same in every language; the
names here are the Rust ones, and each language's guide says how it spells
them ([C](c-abi.md), [Java](java.md), [Python](python.md), [Go](go.md)).

The library decides nothing for a program that the program cannot change.
Everything that is the client's to decide (how long to wait, whether to try
again, how many connections to keep) has a default meant to be reasonable
for most programs, and a setting.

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

A program that sets nothing but the host and the certificates gets: port
5696, TTLV straight over TLS 1.2 or later, the newest KMIP version the
server also speaks, a connection that stays open and is opened again when
lost, 30 seconds of patience, and one repetition of the requests that only
read.

## Where the server is, and who the client is

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `Client::builder(host)` | none: it is required | The server's name or address. | |
| `.port(n)` | 5696 | The server's port. | The server listens elsewhere, or HTTPS has another port. |
| `.tls(TlsConfig)` | the system's authorities, no client certificate | Everything about TLS: the rows of `TlsConfig` below. | Almost always: a KMIP server usually has a private authority and wants a client certificate. |
| `TlsConfig::ca_file(path)` / `ca_pem(bytes)` | the system's authorities | Who may have signed the server's certificate. | The server's certificate comes from a private authority. |
| `TlsConfig::identity_files(cert, key)` / `identity_pem` / `identity_pkcs12` | none | The certificate the client presents. | The server identifies clients by certificate (most do). |
| `TlsConfig::key_passphrase(text)` | none: an encrypted PEM key is an error at once | The passphrase of an encrypted PEM private key. The library never lets OpenSSL ask for it on the terminal. | The key file is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`). A PKCS#12 archive has its own password instead. |
| `TlsConfig::server_name(name)` | the host | The name the server's certificate must have. | Connecting by IP address or through a tunnel. |
| `TlsConfig::insecure_skip_verification()` | verify | Whether the server's certificate is checked at all. | Only in a test with throwaway certificates. |
| `.credential(Credential)` | none | A KMIP credential sent with every request. | The server wants a user name and password, or another credential, besides or instead of the certificate. |

How to use each is in [Connecting](rust/connecting.md).

## Waiting

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.timeout(Some(d))` / `None` | 30 seconds | How long to wait for each read and write on the connection. `None` waits for ever. | An operation takes the server longer (creating a large RSA key), or the program must give up sooner. |
| `.connect_timeout(Some(d))` / `None` | the timeout | How long to wait for the connection to open, when that is not the same. | To find out soon that a server is not there: usually a few seconds. |
| `.pool_wait(Some(d))` / `None` | `None`: for as long as it takes | How long `pool.get()` waits when every connection is in use, before failing with `Error::PoolTimeout`. | A request should fail instead of queueing behind the others. |

`TlsConfig::timeout` and `TlsConfig::connect_timeout` are the same two
settings, for a transport used on its own; on a builder, what the builder is
told counts, whichever is called first.

## Trying again

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.retry(Retry::times(n))` | 1 | How many more times a request is sent when the connection fails. `Retry::never()` is 0. | The network is unreliable (more), or the program has its own retries (never). |
| `Retry::delay(d)` | none | The wait before the first repetition. | Repeating at once would only find the server still restarting. |
| `Retry::backoff(factor)` | 2 | How the wait grows: each is `factor` times the one before. 1 waits the same every time. | Rarely. |
| `Retry::max_delay(d)` | 30 seconds | The longest wait, however much it has grown. | With many repetitions, to bound the whole. |
| `Retry::also([operations])` | none | Operations sent again besides those that only read. | The program knows that repeating that operation is harmless *for it*. |

What is sent again by default, and why nothing else is, is in
[connections.md](connections.md#what-is-sent-again-and-what-is-not). `Retry::also`
is for a program that knows that repeating an operation is harmless *for
it*: the library cannot know, so it does not assume it.

## Connections

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.connection(Connection::...)` | `Persistent` | Whether the connection stays open between requests or one is opened and closed for each (`PerRequest`). | The server or the network does not keep idle connections, or the program talks to the server rarely. |
| `.pool(size)` / `.pool_async(size)` | no pool: one client, one connection | The most connections open, and so the most requests in flight, at once. | Several threads or tasks use the server at once ([connections.md](connections.md#a-pool-for-several-threads)). |
| `.https()` / `.https_path(path)` | straight over TLS; `/kmip` | Whether messages travel as HTTPS requests, and to which path. | The server offers KMIP over HTTPS and that is what gets through the network. |
| `.encoding(Encoding::...)` | `Ttlv` | TTLV, JSON or XML. | The server takes only one of the others on that port. TTLV is the one every KMIP server must have. |

## What is accepted

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.versions([...])` | 2.0, 2.1 and 3.0 | The KMIP versions the client may agree on with the server: the newest both have. | The program must not speak one of them, for example 3.0 while it is a draft. |
| `.version(v)` | agreed with the server | One KMIP version, without asking. | The server does not answer *Discover Versions*, or a test needs a fixed one. |
| `.limits(Limits { max_message_size, max_depth })` | 16 MiB, 64 levels | The largest and most deeply nested response read. | Responses are legitimately larger (a *Locate* of very many objects), or a tighter bound is wanted. |
| `TlsConfig::minimum_version(TlsVersion::...)` | TLS 1.2 | The oldest TLS accepted. KMIP allows none older, so none is offered. | Only TLS 1.3 is allowed. |
| `TlsConfig::cipher_list` / `cipher_suites` | OpenSSL's | The TLS 1.2 cipher suites and the TLS 1.3 ones. | A policy names the suites allowed. |
| `TlsConfig::ca_file`, `server_name`, `insecure_skip_verification` | the system's authorities; the host; verify | How the server's certificate is verified. | See [the first table](#where-the-server-is-and-who-the-client-is). |

How a version is agreed and what differs between them is in
[versioning.md](versioning.md).

## How the library behaves with a server

These are off by default because the default is what KMIP says
([interop.md](interop.md#standard-first-flexible-on-request)):
`.enumeration_names(..)`, `.unreadable_attributes(..)`, `.extension_names(..)`
and `.vendor(..)`.

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.enumeration_names(EnumerationNames::...)` | `ByName` | In JSON and XML, whether enumeration values are written by name (`"SymmetricKey"`) or in hexadecimal (`"0x00000002"`). Both are KMIP's; both are always read. | A server does not read every name. |
| `.unreadable_attributes(UnreadableAttributes::...)` | `Fail` | What happens to a response with an attribute that is not as KMIP defines it: the response fails, or (`Keep`) is read without it and the attribute is kept as it arrived in `unread_attributes`. | A server sends such attributes and the rest of the response is needed. |
| `.vendor(product)` | none | Which product the server is ([vendors.md](vendors.md#the-version-of-the-product)). A request that uses something the product's version lacks fails before it is sent; in JSON and XML the product's own names are read. | The server is a product the library has tables for and its extensions are used. |
| `.extension_names(ExtensionNames::...)` | `Hexadecimal` | In JSON and XML, whether a vendor's items are written in hexadecimal or by the product's names. | The product only reads its own names. |

## What it tells

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `.trace(function)` | nothing | Who is told about every exchange, reconnection and retry ([diagnostics.md](diagnostics.md#3-a-trace-of-every-exchange)). | Finding out why something fails, or logging every exchange. |

The library writes nothing anywhere by itself: no log, no standard output,
no file. It reads the certificate files it is given and no environment
variable: the examples read `KMIP_HOST` and its like, the library does not.
OpenSSL reads its own (`SSL_CERT_FILE`, `SSL_CERT_DIR`) to find the system's
authorities.

## A program that listens

The settings of a listener (`ListenerConfig`), for a program that receives
what a server sends, are in
[Answering the server](rust/server-requests.md#what-the-listener-accepts).
Two of them are decisions with a default like those above:

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| `ListenerConfig::accept_timeout(Some(d))` / `None` | `None`: `accept` waits for as long as it takes | How long `Listener::accept` waits for a server to connect before it fails with a timeout (`listener::is_accept_timeout`). The listener stays usable. | The thread that accepts must be able to stop, or do something else between connections. |
| `ListenerConfig::key_passphrase(text)` | none: an encrypted PEM key is an error of `bind` | The passphrase of the listener's encrypted PEM key. | As for the client. |

## Loading the library (bindings)

A binding that loads the C library at run time checks that it has the
binary interface the binding was generated for (`kmip_abi_version()`
against `KMIP_ABI_VERSION` of the header, [releases](releases.md#the-abi-of-the-c-library)),
and refuses it otherwise, saying which file it loaded, its ABI and the one
needed. The version of the library is not compared: the binding and the
library are released apart, and any release of the library of the same
ABI, as new as the binding's or newer, will do.

| Setting | Default | What it decides | Change it when |
|---|---|---|---|
| Java: system property `kmipkit.library.checkAbi=false` | `true` | Whether a library of another ABI is refused when it is loaded ([Java troubleshooting](java/troubleshooting.md#the-library-has-another-abi)). | Testing a library built apart on purpose, knowing that its structures may not be the jar's. |
| Python: `load_library(path, check_abi=False)` | `True` | The same, for Python ([Python install](python/install.md)). | The same. |

Go has no such setting: it is compiled against the header, and a program
started with a library of another ABI stops at once
([Go troubleshooting](go/troubleshooting.md#the-library-has-another-abi));
the remedy is to build it against the library's headers.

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
