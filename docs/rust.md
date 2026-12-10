# KMIPKit for Rust

`kmipkit` is a client library for [KMIP](kmip.md), the OASIS protocol that
key management servers (KMS, HSM front ends) speak. A program uses it to have a
server create, store, hand out and use keys, certificates and secrets,
without knowing how the protocol is written.

```rust
use kmipkit::spec::CryptographicUsageMask;

let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
let key = client
    .create_aes_key(256)
    .name("backups")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?
    .unique_identifier;
client.activate(&key).send()?; // a new key is Pre-Active: it encrypts nothing yet
let encrypted = client.encrypt(&key, b"the data").send()?;
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions has a call ([the list](rust/operations.md)); the five server-to-client ones are answered ([guide](rust/server-requests.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL. |
| **Shape** | Synchronous by default. The same client with `.await`, on tokio, behind the feature `tokio`. A pool for threads and one for tasks. |
| **Needs** | Rust 1.94 or later. OpenSSL 3.0 or later with its headers, found at build time ([platforms.md](platforms.md)). |
| **Systems** | Linux, macOS and Windows: the tests run on the three on every change ([where it is tested](platforms.md#where-it-is-tested)). |
| **Brings in** | Four crates and what they need: `openssl`, `zeroize`, `serde_json` (JSON) and `roxmltree` (XML). With the feature `tokio`, also `tokio` and `tokio-openssl`. |
| **Is not** | A KMIP server or proxy, a key store, or a cryptography library: it computes nothing itself; the server does. |
| **State** | Version 0.1.0. No release has been made yet and the crate is not on crates.io; releases are tagged `rust-vX.Y.Z` and published to crates.io, with a [changelog](../crates/kmipkit/CHANGELOG.md) ([releases](releases.md)). Tested against one real server so far ([what was tested](interop.md)). See [stability](rust/stability.md). |
| **License** | Apache-2.0. |

Using it from C, Java, Python or Go: [c-abi.md](c-abi.md),
[java.md](java.md), [python.md](python.md), [go.md](go.md).

## Install

Once the crate is released, it is on crates.io, and this is all:

```sh
cargo add kmipkit                    # cargo add kmipkit --features tokio: with the asynchronous client
```

**Nothing is on crates.io yet**: the release workflow publishes the crate
there with its first release ([releases](releases.md#cratesio)). Until
then, cargo takes the crate from the repository on GitHub:

```toml
[dependencies]
kmipkit = { git = "https://github.com/NeverWe1come/KMIPKit" }
```

Cargo finds the crate `kmipkit` inside the repository by its name, fetches
the default branch, and records the commit in `Cargo.lock`. Add
`rev = "<commit>"` to name the commit yourself, or `branch = "main"` to
say which branch. Each form works from an empty project: with cargo
1.100.1, no `rev`, `rev`, `branch` and `features = ["tokio"]`; with cargo
1.94.1, the oldest the crate supports, no `rev`; and `cargo fetch` with
`net.git-fetch-with-cli = true`, which uses the system's `git`
([what was tried](decisions/0025-publishing-to-registries.md#record-before-the-first-release)).

Or clone the repository next to your project and depend on the clone by
path, which is what to do to work on the crate itself:

```bash
git clone https://github.com/NeverWe1come/KMIPKit
```

```toml
[dependencies]
kmipkit = { path = "../KMIPKit/crates/kmipkit" }
```

For the asynchronous client add `features = ["tokio"]` to either line
([From asynchronous code](connections.md#from-asynchronous-code)).

### From the files of a release

A GitHub release of the crate (tag `rust-vX.Y.Z`) has
`kmipkit-X.Y.Z.crate` among its files ([releases](releases.md#what-a-release-contains)),
the file crates.io serves for that version. Once the crate is on
crates.io, `cargo add kmipkit` is the normal way and takes the same file.
Without crates.io (a machine with no access to it, or to check a release
before it is published), the `.crate` is a gzipped tar of the crate's
sources: unpack it into the project and depend on it by path.

```bash
mkdir -p vendor
tar -xzf kmipkit-0.1.0.crate -C vendor      # vendor/kmipkit-0.1.0/
```

```toml
[dependencies]
kmipkit = { path = "vendor/kmipkit-0.1.0" }
```

Check the file against the release's `SHA256SUMS` first
([checking a download](releases.md#checking-a-download)). cargo
takes no `.crate` from a URL or a file directly. The crate's own
dependencies still come from crates.io, or from a mirror or a `cargo
vendor` directory configured in `.cargo/config.toml` (`[source]`); a
project that already depends on `kmipkit` from crates.io or git can point
it at the unpacked copy with `[patch.crates-io]` or `[patch."<git url>"]`
instead of changing the dependency. A new project builds against the
unpacked `kmipkit-0.1.0.crate` of `cargo package` with `cargo build
--offline` and the dependencies in cargo's cache
([what was tried](decisions/0025-publishing-to-registries.md#record-before-the-first-release)).

Until a first release, a version is a commit: `Cargo.lock` holds the one
a `git` dependency is at (`source = "git+https://...#<commit>"`), and
`git rev-parse HEAD` the one of a clone. Move it on purpose
([stability](rust/stability.md)). Once the crate is released, its version
on crates.io names it (`kmipkit = "0.1"`), and the tag `rust-vX.Y.Z` the
commit it was built from ([releases](releases.md)).

The build needs Rust 1.94 or later, OpenSSL 3.0 or later with its headers,
and a C compiler. [platforms.md](platforms.md) says what that is on each
system and where it is tested. On Debian and Ubuntu:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

If the build does not find OpenSSL, see
[troubleshooting](rust/troubleshooting.md#the-build-does-not-find-openssl).

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is [`examples/quickstart.rs`](../crates/kmipkit/examples/quickstart.rs);
copy it as the `src/main.rs` of a new project.

<!-- example: crates/kmipkit/examples/quickstart.rs -->
```rust
//! The first request: connect, have the server make a key, read it back and
//! destroy it.
//!
//! This file is a whole program and uses nothing of the other examples, so
//! that it can be copied as the `src/main.rs` of a new project.
//!
//! ```text
//! KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//!     cargo run --example quickstart
//! ```
//!
//! With a server this library has a profile for, name it in `KMIP_PROFILE`,
//! the product and then its version: `KMIP_PROFILE="Cosmian KMS 5.30.0"`.
//! Without one the client speaks standard KMIP.

use std::env;
use std::process::ExitCode;

use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // An error says what happened; its hint, what may fix it.
            eprintln!("error: {error}");
            if let Some(hint) = error.hint() {
                eprintln!("hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Error> {
    // Where the server is, from the environment.
    let host = env::var("KMIP_HOST").unwrap_or_else(|_| "localhost".into());
    let port = match env::var("KMIP_PORT") {
        Ok(port) => port.parse().expect("KMIP_PORT is a number"),
        Err(_) => 5696,
    };

    // Whom to trust (the authority that signed the server's certificate)
    // and who we are (a client certificate and its private key).
    let mut tls = TlsConfig::new();
    if let Ok(ca) = env::var("KMIP_CA") {
        tls = tls.ca_file(ca);
    }
    if let (Ok(certificate), Ok(key)) = (env::var("KMIP_CERT"), env::var("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }

    // A server that needs more than KMIP says (Cosmian KMS, for one) is named
    // by its profile, which sets what it needs. A server that follows KMIP
    // needs none.
    let mut builder = Client::builder(host).port(port).tls(tls);
    if let Ok(named) = env::var("KMIP_PROFILE") {
        let (product, version) = named.rsplit_once(' ').unwrap_or((&named, ""));
        let profile = kmipkit::profiles::find(product, version)
            .unwrap_or_else(|error| panic!("KMIP_PROFILE: {error}"));
        builder = builder.profile(profile);
    }

    // Connecting agrees on the newest KMIP version both ends speak.
    let mut client = builder.connect()?;
    println!("connected, speaking KMIP {}", client.version());

    // The server makes a 256-bit AES key and answers with its identifier.
    let created = client
        .create_aes_key(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()?;
    let id = created.unique_identifier;
    println!("created {id}");

    // Get returns the object. Its bytes are erased from memory when `got`
    // is dropped.
    let got = client.get(&id).send()?;
    let bytes = got.object.key_bytes().map_or(0, <[u8]>::len);
    println!("read it back: {bytes} bytes of key");

    client.destroy(&id).send()?;
    println!("destroyed {id}");
    Ok(())
}
```

Run it against your server:

```bash
export KMIP_HOST=kms.example.com
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
cargo run
```

```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test
server of this repository answers.

**No KMIP server at hand?** The repository has the one its tests use. It
answers *Create*, *Get*, *Destroy* and *Discover Versions*, which is what
this program needs, and *Register*, *Get Attributes*, *Locate*,
*Activate*, *Revoke*, the four attribute operations, *Encrypt* and
*Decrypt* (a XOR with the key, not cryptography), keeping its objects in
memory ([how](testing.md#the-fake-server)). In a clone of the repository:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

```text
ready 38797 42069
```

It wrote a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, and listens on the first port (KMIP
over TLS; the second is HTTPS) until its standard input is closed. In
another terminal:

```bash
export KMIP_PORT=38797
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
cargo run -p kmipkit --example quickstart
```

**When it fails** it says why, and usually what to check:

```text
error: TLS handshake failed: error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed: self-signed certificate in certificate chain
hint: check `TlsConfig`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `identity_files` the certificate the server expects from this client.
```

That one is a missing `KMIP_CA`. The ones that come up first are in
[troubleshooting](rust/troubleshooting.md).

## How every call is shaped

There is one pattern, and the sixty-odd operations follow it:

```rust
use kmipkit::client::WithAttributes;

let response = client             // a `Client`: one connection
    .create_aes_key(256)          // a method per operation starts a call...
    .name("backups")              // ...more methods refine the request...
    .extractable(false)
    .send()?;                     // ...and `send` exchanges it.
let key = response.unique_identifier;   // a response type per operation
```

- **`Client`** is one connection to one server. It is made by
  `Client::builder(host)`, where everything about the connection is said,
  once ([every setting](configuration.md)).
- **A call** does nothing until `send`. Before that it can be checked
  (`validate`) and printed (`preview`) without a server
  ([diagnostics](diagnostics.md)).
- **A response** has the fields the specification gives that operation, with
  Rust types: `response.unique_identifier`, `response.object`,
  `response.data`.
- **An error** is a `kmipkit::Error`. `error.kind()` says which of thirteen
  kinds it is, and `error.hint()` what may fix it
  ([errors](rust/errors.md)).
- **Nothing of the protocol shows** unless you ask for it: no tags, no TTLV,
  no batch items. They are there when needed (`kmipkit::protocol`,
  `kmipkit::ttlv`).

## Guides

Each starts from a program of
[`crates/kmipkit/examples/`](../crates/kmipkit/examples/README.md) that runs
against any KMIP server.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](rust/connecting.md) | [`connect.rs`](../crates/kmipkit/examples/connect.rs) |
| Create a key, find it, activate it, rotate it, retire it | [Keys: the life of a key](rust/keys.md#the-life-of-a-key) | [`key_lifecycle.rs`](../crates/kmipkit/examples/key_lifecycle.rs) |
| Read and change attributes; find objects with *Locate* | [Keys: attributes](rust/keys.md#attributes) | [`key_lifecycle.rs`](../crates/kmipkit/examples/key_lifecycle.rs) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](rust/keys.md#getting-keys-in-and-out) | [`wrap_export.rs`](../crates/kmipkit/examples/wrap_export.rs) |
| Have the server issue a certificate | [Keys: certificates](rust/keys.md#certificates) | [`certificate.rs`](../crates/kmipkit/examples/certificate.rs) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](rust/cryptography.md#encrypt-and-decrypt) | [`encrypt.rs`](../crates/kmipkit/examples/encrypt.rs) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](rust/cryptography.md#sign-and-verify) | [`sign.rs`](../crates/kmipkit/examples/sign.rs) |
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](rust/batches.md) | [`batch.rs`](../crates/kmipkit/examples/batch.rs) |
| Use the server from several threads | [A pool for several threads](connections.md#a-pool-for-several-threads) | [`pool.rs`](../crates/kmipkit/examples/pool.rs) |
| Use it from `async` code | [From asynchronous code](connections.md#from-asynchronous-code) | [`async_pool.rs`](../crates/kmipkit/examples/async_pool.rs) |
| Receive what a server sends: *Put*, *Notify*, *Query*; listen, and stop listening | [Answering the server](rust/server-requests.md), [stopping a listener](rust/server-requests.md#stopping) | [`listener.rs`](../crates/kmipkit/examples/listener.rs) |
| Talk to a server that reads only some forms: its profile, the settings of a connection and of a call; several servers at once | [Server profiles and settings](profiles.md), [connecting: a server's profile](rust/connecting.md) | [`profiles.rs`](../crates/kmipkit/examples/profiles.rs) |
| Use what a product adds to KMIP | [Vendor extensions](vendors.md) | [`certificate.rs`](../crates/kmipkit/examples/certificate.rs) |
| Find out why something fails; see an answer the library will not read (`send_raw`) | [Diagnostics](diagnostics.md), [Troubleshooting](rust/troubleshooting.md#the-server-answers-something-the-library-does-not-read) | [`diagnostics.rs`](../crates/kmipkit/examples/diagnostics.rs) |

## Reference

| What | Where |
|---|---|
| Every setting, its default and when to change it | [configuration.md](configuration.md) |
| What happens when a connection is lost; what is sent again; pools | [connections.md](connections.md) |
| Every operation and its call | [rust/operations.md](rust/operations.md) |
| The shortcuts (`create_aes_key`, `.name`, `.usage`...), what each fills, and how each is written in C, Java, Python and Go | [shortcuts.md](shortcuts.md) |
| Every kind of error, its cause and what to do | [diagnostics.md](diagnostics.md#0-the-kind-of-error), [rust/errors.md](rust/errors.md) |
| Threads, closing, lifetimes, cancelling | [rust/safety.md](rust/safety.md) |
| Secrets in memory and in logs | [secrets.md](secrets.md) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| What is stable, what may change, supported Rust | [rust/stability.md](rust/stability.md) |
| Every type, function and constant | The crate's rustdoc, below |

The rustdoc is the reference to search: every operation is a method of
`Client`, every request and response a type of `kmipkit::protocol::operations`,
every tag, enumeration and mask of the specification a constant of
`kmipkit::spec`. It is not hosted anywhere yet; build it from a clone:

```bash
cargo doc -p kmipkit --all-features --no-deps --open
```

## Leaving

A program that wants to be able to change library keeps `kmipkit` behind a
trait of its own with the few things it does (`encrypt`, `decrypt`,
`new_key`...). Nothing in the library works against that: `Client` is a
plain value, the identifiers are text (`Identifier::Id`), and keys and data
come out as bytes. What stays on the other side of the server (the keys,
their names and attributes) is KMIP's, not this library's: any other KMIP
client reads it.
