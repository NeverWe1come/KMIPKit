# Installation

Part of the [Rust guide](../rust.md). How to add `kmipkit` to a project:
from Git or a clone today, from crates.io once the crate is released, or
from the `.crate` file of a release; what the build needs; and the
feature of the asynchronous client.

| To | Read |
|---|---|
| Know what the build needs | [Requirements](#requirements) |
| Add the crate to a project today | [From Git](#from-git), [from a clone](#from-a-clone) |
| Add it once it is released | [From crates.io](#from-cratesio) |
| Use the `.crate` file of a release | [From the files of a release](#from-the-files-of-a-release) |
| Use the asynchronous client | [The `tokio` feature](#the-tokio-feature) |
| Know which version a project has | [Versions before the first release](#versions-before-the-first-release) |

## Requirements

The build needs Rust 1.94 or later, OpenSSL 3.0 or later with its headers,
and a C compiler. [platforms.md](../platforms.md) says what that is on each
system and where it is tested. On Debian and Ubuntu:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

If the build does not find OpenSSL, see
[troubleshooting](troubleshooting.md#the-build-does-not-find-openssl).

## From crates.io

Once the crate is released, it is on crates.io, and this is all:

```sh
cargo add kmipkit                    # cargo add kmipkit --features tokio: with the asynchronous client
```

**Nothing is on crates.io yet**: the release workflow publishes the crate
there with its first release ([releases](../releases.md#cratesio)). Until
then, take it from Git or from a clone.

## From Git

Cargo takes the crate from the repository on GitHub:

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
([what was tried](../decisions/0025-publishing-to-registries.md#record-before-the-first-release)).

## From a clone

Clone the repository next to your project and depend on the clone by
path, which is what to do to work on the crate itself:

```bash
git clone https://github.com/NeverWe1come/KMIPKit
```

```toml
[dependencies]
kmipkit = { path = "../KMIPKit/crates/kmipkit" }
```

## From the files of a release

A GitHub release of the crate (tag `rust-vX.Y.Z`) has
`kmipkit-X.Y.Z.crate` among its files ([releases](../releases.md#what-a-release-contains)),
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
([checking a download](../releases.md#checking-a-download)). cargo
takes no `.crate` from a URL or a file directly. The crate's own
dependencies still come from crates.io, or from a mirror or a `cargo
vendor` directory configured in `.cargo/config.toml` (`[source]`); a
project that already depends on `kmipkit` from crates.io or git can point
it at the unpacked copy with `[patch.crates-io]` or `[patch."<git url>"]`
instead of changing the dependency. A new project builds against the
unpacked `kmipkit-0.1.0.crate` of `cargo package` with `cargo build
--offline` and the dependencies in cargo's cache
([what was tried](../decisions/0025-publishing-to-registries.md#record-before-the-first-release)).

## The `tokio` feature

For the asynchronous client, `kmipkit::aio`, add `features = ["tokio"]`
to the dependency, whichever form it has:

```toml
kmipkit = { git = "https://github.com/NeverWe1come/KMIPKit", features = ["tokio"] }
```

It brings in `tokio` and `tokio-openssl`; without it the crate has no
asynchronous dependency
([supply chain](../evaluating/supply-chain.md#with-the-asynchronous-client)).
How the asynchronous client is used is in
[concurrency](concurrency.md#asynchronous-code).

## Versions before the first release

Until a first release, a version is a commit: `Cargo.lock` holds the one
a `git` dependency is at (`source = "git+https://...#<commit>"`), and
`git rev-parse HEAD` the one of a clone. Move it on purpose
([stability](stability.md)). Once the crate is released, its version
on crates.io names it (`kmipkit = "0.1"`), and the tag `rust-vX.Y.Z` the
commit it was built from ([releases](../releases.md)).
