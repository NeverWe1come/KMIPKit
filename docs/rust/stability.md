# Stability of the Rust interface

Part of the [Rust guide](../rust.md). What can be relied on today, what can
change, and how to live with that. The project's releases, versions and
promises that hold for every language are in [releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); this page
is what they mean for a Rust program.

## Current status

| | Today |
|---|---|
| Version | `0.4.0` in `crates/kmipkit/Cargo.toml`, the crate's own: the C library and the bindings have theirs ([releases](../releases.md#each-package-has-its-own-version)). |
| Releases | 0.1.0, 0.2.0, 0.3.0 and 0.4.0. The release workflow builds each, tagged `rust-vX.Y.Z`, with the `.crate` file and an SBOM, and publishes the crate to [crates.io](https://crates.io/crates/kmipkit) ([releases](../releases.md#cratesio)), from where docs.rs builds its documentation ([docs.rs/kmipkit](https://docs.rs/kmipkit)). |
| Changelog | [`crates/kmipkit/CHANGELOG.md`](../../crates/kmipkit/CHANGELOG.md): a section per release; what is on `main` and not released yet is under *Unreleased*. |
| Compatibility promise | Semantic Versioning by compatibility. While the version is 0.x, a PATCH never breaks and a MINOR may, saying how in the changelog ([what a version number says](../releases.md#what-a-version-number-says)). On `main`, between two releases, the interface can change from one commit to the next. |

A program that takes the crate from crates.io has a version:
`kmipkit = "0.3"` takes the PATCH releases of 0.3 and no MINOR, and
`Cargo.lock` records the one it has. A program that takes what is on
`main` and not released yet, as a `git` dependency or from a clone by path
([installation](install.md#from-git)), has a commit instead.

With a `git` dependency, `Cargo.lock` records the commit
(`source = "git+https://github.com/NeverWe1come/KMIPKit#<commit>"`),
and the build stays there until `cargo update -p kmipkit` moves it to the
newest commit of the branch. To make the commit part of `Cargo.toml`
itself, where a reviewer reads it, name it:

```toml
[dependencies]
kmipkit = { git = "https://github.com/NeverWe1come/KMIPKit", rev = "<commit>" }
```

With a clone, the commit it is at is the version:

```bash
git -C ../KMIPKit rev-parse HEAD          # which commit is this
git -C ../KMIPKit checkout <commit>       # stay at, or go back to, one
```

`Cargo.lock` does not record the commit of a path dependency, so write it
down where a reviewer reads it, for example in the project's own README.

## What does not change

These are fixed already, and a test or a generator holds each:

| What | Why it can be relied on |
|---|---|
| The number of each `ErrorKind` (`kind.code()`) | A number is never changed or used again; a new kind gets the next one ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test holds the list. |
| Which kind comes from where (`kind.origin()`) | Part of the interface, as the numbers are ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). The words of a message, a hint, a detail or a line of the logs are not: they change between versions. Decide by the kind and the `ResultReason`. |
| The names in `kmipkit::spec` | Tags, enumerations and masks are generated from the tables of the specification and are named as it names them ([codegen.md](../codegen.md)). |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The oldest Rust that builds it | 1.94: `rust-version` in `Cargo.toml`, built on every change by the job `msrv` of [`ci.yml`](../../.github/workflows/ci.yml). |

## What can change

Everything else, in a MINOR release while the version is 0.x: the names of methods and types,
what a builder takes, the fields of a response, the variants of an error.
The shape (a builder, a method per operation, `send`, a response type per
operation, one `Error` with a kind) is what the examples and the other four
languages are built on; that is a reason to expect it to stay, not a
promise.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

The format of a server profile file is settled: a file with `format: 1`
will be read the same way by every later version
([format](../profiles/format.md)).

## How the interface grows without breaking

The public enumerations and structs that a later release can foreseeably
grow are `#[non_exhaustive]`, so that a new variant or field is not a
breaking change. A `match` on one of these enums needs a `_` arm; a struct
among them cannot be written as a literal outside the crate, and is made
from its constructor or `default()` and changed field by field:

| Type | What may be added |
|---|---|
| `kmipkit::Error`, `kmipkit::ErrorKind`, `kmipkit::Origin` | A variant; a kind, with the next number; an origin. |
| `client::Sent` (made with `Sent::new`) | Something more of how a refused request was written. |
| `kmipkit::client::Event` | An event of the trace. |
| `kmipkit::transport::Error` | A way for an exchange to fail (`ListenerClosed` was one). |
| `protocol::Error`, `codec::Error` (made with `codec::Error::new`), `profiles::{Error, LoadError}` | A failure; a field. |
| `ttlv::{EncodeError, DecodeError, DecodeErrorKind, Value}` | A failure; a TTLV type of a later KMIP. |
| `ttlv::Limits`, `codec::Naming`, `client::{Settings, CallOptions}` | A bound or a setting (from `default()` / `CallOptions::new()`). |
| `Version`, `transport::{TlsVersion, Encoding}` | A KMIP version, a TLS version, an encoding. |
| The settings enums (`TagNames`, `MaskNames`, `EnumerationNames`, `ExtensionNames`, `JsonNumbers`, `JsonDateTimes`, `StructureTypes`, `XmlNamespace`, `TextReading`, `UnreadableAttributes`, `Negotiation`) and `profiles::{Setting, Note, Entry, Table, Identifies, VersionFrom, Detected}` | A form a server needs; a way a server names itself; what a detection finds. |
| `client::Connection` | A transport. |
| `s2c::{End, Refusal, Reply}` | An end of a request a server sends; a field. |
| `protocol::{Credential, Identifier, ManagedObject, KeyMaterial, Attribute, AdjustmentValue, Data, LeaseTime, EphemeralSetting}` | A kind of credential, object, key material or attribute a later KMIP adds. |
| Every enumeration of `kmipkit::spec`, and `Tag` (generated) | A value a later KMIP version adds. |

```rust
use kmipkit::ErrorKind;

match error.kind() {
    ErrorKind::Connection | ErrorKind::Timeout => println!("the server may be down"),
    ErrorKind::Server => println!("the server refused"),
    _ => println!("something else: {error}"),
}
```

Left exhaustive on purpose, because a program builds them as literals or
destructures them and what they hold is fixed:

| Type | Why |
|---|---|
| The request and response payload structs of `kmipkit::protocol` | Their fields are those of the specification's payload; a program reads them by field and destructures them, and the builders make them. They change only when KMIP changes a payload, which only a new KMIP version does. Supporting another version is a MINOR release when the payloads stay as they are ([releases](../releases.md#what-a-version-number-says)); a version that adds a field to an existing payload changes what a program sends and reads, and is released as a breaking change (MAJOR; a MINOR that says so while the version is 0.x). `#[non_exhaustive]` would cost every program its struct literals and patterns to spare a break that such a version brings anyway. |
| `protocol::{KeyValue, AttributeReference}`, `spec::Enumerated<T>` | A value with a fixed shape (a known value or a raw number; bytes or a structure) that a program matches on both ways. |
| `transport::Received`, `ttlv::Ttlv` | A tag, a type and a value: the TTLV item itself, which has no more parts. |
| The vendor tables (`vendors::{Vendor, TagEntry, ValueEntry, Life, Since}`) and the products they belong to (`vendors::{Product, ProductVersion}`) | Rows of generated tables, written as literals by the generator. |

Adding to one of these is a breaking change, and while the version is 0.x
a MINOR release can make it.

## Features

| Feature | Default | What it adds |
|---|---|---|
| `tokio` | off | The asynchronous client, `kmipkit::aio`, and the crates `tokio` and `tokio-openssl`. Without it the crate has no asynchronous dependency. |
| `profile-files` | off | Loading server profiles from files at run time (`profiles::load_file`), and the crate `saphyr-parser`. |

There is no other feature. The three encodings and both transports are
always built.

## Dependencies in the interface

No type of `openssl`, `tokio`, `serde_json` or `roxmltree` appears in the
public interface, so a new major version of one of them does not change it.
The exceptions are `zeroize`, as `Secret<T>` asks `T: zeroize::Zeroize`, and
`log`, whose `LevelFilter` is how `kmipkit::logging` gives a level.

What the crate brings into a build, and how that is kept small, is in
[supply chain](../evaluating/supply-chain.md#the-dependency-tree).

## Minimum supported Rust version

Rust 1.94, the edition 2024. It is checked on every change. When it may be
raised is not decided: there is no policy yet, such as "the last N stable
versions". Raising it changes `rust-version`, so cargo says so instead of
failing in the middle of a build.

## Upgrading from one version to another

There is no migration guide. From 0.3.0 to 0.4.0 nothing was removed or
renamed, and one type changed: `CheckResponse::unique_identifier` is an
`Option`, `None` when the server denies the use, so a program that reads
it has to change. Otherwise what was added to a type is to one that is
`#[non_exhaustive]`, so a program that built with 0.3.0 builds with 0.4.0
as it is. What changed in behaviour is under *Changed* and *Fixed* in the
changelog, and one change may need work: retiring an Active object over
KMIP 3.0 deactivates it, where it marked it Compromised, and revokes it
only if the reason is a compromise. From one release to the next, the
changelog says what a MINOR changed or removed, under *Changed* and
*Removed*. To move:

1. Read the changelog's sections between the version you have and the one
   you move to. From one commit of `main` to another, read
   `git log <old>..<new> -- crates/kmipkit` instead: the commit messages
   say what changed.
2. Change the version in `Cargo.toml` (`kmipkit = "0.3"`), or the commit,
   and write down which.
3. Build. The compiler finds what was renamed. What it cannot find is a
   change of behaviour, and those are the commits to read: a default, what
   is retried, what is validated.
4. Run the program against your server before trusting it. The library is
   tested against three real servers
   ([what was tested](../interop.md#servers-tested)); yours may be
   another.

A program that keeps `kmipkit` behind an interface of its own has one place
to change ([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## Known gaps

- A deprecation policy before 1.0. From 1.0 on, what is deprecated is said
  one MINOR before it is removed ([what is supported](../releases.md#what-is-supported)).
- A check of semantic versioning by a machine: no `cargo-semver-checks` or
  similar in CI. The rule is written ([releases](../releases.md#what-a-version-number-says));
  it is kept by review.
- A long-term-support branch or backports.
- A policy for raising the minimum Rust version.
