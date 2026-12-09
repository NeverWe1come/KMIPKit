# Contributing to KMIPKit

Thank you for helping. KMIPKit aims to be a KMIP client that anyone can
read, audit and extend, so the rules below favour clarity over cleverness.

A vulnerability is not reported here: see [`SECURITY.md`](SECURITY.md).

## Before you start

1. Read [`docs/architecture.md`](docs/architecture.md) to see where things
   live.
2. Read [`docs/versioning.md`](docs/versioning.md): every change touches
   KMIP versions somehow, and there are strict rules about where
   version-specific logic may go.
3. Skim the [decision records](docs/decisions/README.md) to learn why
   things are the way they are. If you want to change one of those
   decisions, propose a new record.

The task you have probably come for has its own page:

| To | Read |
|---|---|
| Add or change a KMIP operation | [`docs/adding-an-operation.md`](docs/adding-an-operation.md) |
| Add a tag, an enumeration value or a correction to the tables | [`docs/codegen.md`](docs/codegen.md) |
| Add what a vendor's product adds to KMIP | [`docs/vendors.md`](docs/vendors.md) |
| Record what a server does differently | [`docs/interop.md`](docs/interop.md) |
| Add a check to the verification of a server | [`verifications/README.md`](verifications/README.md#adding-a-check) |
| Change the C ABI or a binding | [`docs/c-abi.md`](docs/c-abi.md), [`docs/java.md`](docs/java.md), [`docs/python.md`](docs/python.md), [`docs/go.md`](docs/go.md) |
| Write or run tests | [`docs/testing.md`](docs/testing.md) |
| Release a package, or change the C ABI | [`docs/releases.md`](docs/releases.md) |

## What you need

Rust 1.94 or later, OpenSSL with its headers, and a C compiler
([`docs/platforms.md`](docs/platforms.md)). For the fuzzers, a nightly
compiler and cargo-fuzz ([`fuzz/README.md`](fuzz/README.md)). For a
binding, its language: Java 22 with Maven, Python 3.10, Go 1.24.

## The specification is the source of truth

- Behaviour must follow the OASIS KMIP specification, not another
  implementation. Cite the section you implement in the doc comment, for
  every version it applies to (for example `KMIP 2.1 §6.1.11, KMIP 3.0
  §6.1.12`).
- When the specification is ambiguous or contradicts itself, document the
  choice in the code and, if it affects behaviour, in a decision record.

## Hard rules

Most are checked by CI; a pull request or commit that breaks them will not
be accepted.

- **No hand-written protocol constants.** Tags, enumeration values and
  mask bits come from the generated code in
  `crates/kmipkit/src/**/generated/`. Write `Tag::UniqueIdentifier`, never
  its number. `cargo xtask check` enforces this for tags; reviewers
  enforce it for everything else.
- **No generated code edited by hand.** Change the extracted tables in
  `spec/` or the generator in `crates/xtask`, then regenerate.
- **No `unsafe`** in the library (`unsafe_code` is forbidden). The C ABI,
  `crates/kmipkit-ffi`, is the only crate that allows it.
- **Every public item is documented.**
- **Code written for one server says so.** Anything done only because a
  particular server or device departs from the specification carries an
  `INTEROP` note where it is done: date, server and version, change,
  reason and what the standard says. The format is in
  [`docs/interop.md`](docs/interop.md#marking-code-written-for-a-server);
  reviewers enforce it.
- **The standard is the default.** What a server needs beyond KMIP is an
  option, off unless asked for, never a change of what is sent by default
  ([decision 0013](docs/decisions/0013-standard-first-flexible-on-request.md)).
- **Nothing read from the other end makes the library panic.** A panic
  (`unwrap`, `expect`, an index) is only for what the code itself
  guarantees; what a server sends ends in an `Error`. The fuzzers in
  [`fuzz/`](fuzz/README.md) look for the exceptions.
- **A field that can hold a secret is a `Secret`**, and is listed in
  [`docs/secrets.md`](docs/secrets.md).
- **An error has a kind.** A new variant of `Error` gets an `ErrorKind`; a
  new kind gets the next number and never another's
  ([decision 0018](docs/decisions/0018-errors-have-a-kind-with-a-number.md)).
- **What Rust can do, C can do.** The C ABI is the whole library
  ([docs/c-abi.md](docs/c-abi.md)). Something new in the public API is
  reachable from C in the same change: an operation, by running
  `cargo xtask ffi`; a setting, a field in `kmip_options`; anything else,
  a function in `crates/kmipkit-ffi` with its test in `tests/c/abi.c`. The
  headers are generated: never edited
  ([decision 0019](docs/decisions/0019-the-c-abi.md)).
- **What C can do, the bindings can do.** After `cargo xtask ffi`, run
  `cargo xtask java`, `cargo xtask python` and `cargo xtask go`: an
  operation or a constant reaches the three without writing a line. A new
  function of the ABI gets its wrapper in each runtime, with its test
  ([decision 0020](docs/decisions/0020-the-bindings.md)).
- **What the client decides is a setting.** A timeout, a number of
  attempts, a size: if the value is the program's to choose, it has a
  reasonable default, a method on the builder, a row in
  [`docs/configuration.md`](docs/configuration.md) and a test in
  `tests/settings.rs`
  ([decision 0017](docs/decisions/0017-client-decisions-are-settings.md)).
- **A new dependency is a decision.** The library has four
  ([why each](docs/evaluating/supply-chain.md#the-four-that-were-chosen));
  a fifth needs a reason that outweighs what every user then has to
  review, and must pass [`deny.toml`](deny.toml). The bindings have none.
- **A change says what it changes for users.** A change to a published
  package (the crate, the C library, Java, Python, Go) adds its line under
  *Unreleased* in that package's `CHANGELOG.md`, in the same commit. A
  change that breaks the binary interface of the C library (see
  [`docs/releases.md`](docs/releases.md#the-abi-of-the-c-library)) says so
  there, and the next C release gets a new `KMIP_ABI_VERSION`.
- **Tests are never disabled silently.** No `#[cfg(any())]`, no
  commented-out tests. A known failure is marked
  `#[ignore = "reason and tracking note"]`.

## Local checks

Run these before committing; CI runs the same commands.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo xtask check
cargo xtask codegen --check
cargo xtask ffi --check
cargo xtask doc-examples --check
```

If the change reaches the C ABI, also the generated part of each binding,
and the tests of the bindings it touches
([`docs/testing.md`](docs/testing.md#the-bindings)):

```bash
cargo xtask java --check
cargo xtask python --check
cargo xtask go --check
```

CI also runs the tests on macOS and Windows, with every feature, and with
the oldest Rust supported; checks the dependencies against `deny.toml`
(`cargo deny check`, if you have
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)); and runs the
fuzzers. See [`docs/testing.md`](docs/testing.md#continuous-integration).

## Releasing

A release is a commit to `master`; CI makes the tag and the GitHub release,
then publishes to the registries
([`docs/releases.md`](docs/releases.md#making-a-release),
[decision 0021](docs/decisions/0021-versions-and-releases.md),
[decision 0025](docs/decisions/0025-publishing-to-registries.md)):

1. For each package to release, bump its version by SemVer: MAJOR when a
   user must change, MINOR when something is added (an operation, a
   setting, a KMIP version), PATCH for a fix; while it is 0.x, a MINOR may
   break. The version is in `crates/kmipkit/Cargo.toml`,
   `crates/kmipkit-ffi/Cargo.toml`, `bindings/java/pom.xml`,
   `bindings/python/pyproject.toml` with `__version__` in
   `src/kmipkit/__init__.py`, or `bindings/go/version.go`.
2. In its `CHANGELOG.md`, move the lines under *Unreleased* to
   `## [X.Y.Z] - YYYY-MM-DD`, and leave an empty *Unreleased*.
3. For the C library, if its binary interface broke since its last
   release, give `KMIP_ABI_VERSION` (in `crates/kmipkit-ffi/src/item.rs`)
   the next number and run `cargo xtask ffi`, `java`, `python` and `go`.
   A fix of the core that Python users need is also a PATCH of the Python
   package, whose wheels carry the library.
4. `cargo xtask check` (it checks the versions against the changelogs),
   the local checks above, one commit, push.

When CI, Java, Python, Go and Dependencies pass on that commit,
`release.yml` tags every package whose version is new and releases it.
Then it publishes the crate to crates.io, the Python package to PyPI and
the jar to Maven Central, each after the maintainer approves its job
([registries](docs/releases.md#registries)); the Go module needs only its
tag. The first release of a package is started by hand:
`gh workflow run release.yml --ref master -f package=<package> -f publish=true`,
after a dry run with `publish=false`, which publishes nothing.

## Documentation

The documentation is held to the same standard as the code: what it says
is true of the repository, and something checks it.

- **A sample that is shown is a sample that is built.** A ```` ```rust ````
  block in `README.md` or `docs/` is compiled by
  `cargo xtask doc-examples`; a whole program is shown from its file in
  `crates/kmipkit/examples/`. The C, Java, Python and Go guides have the
  same kind of test ([`docs/testing.md`](docs/testing.md#the-examples-of-the-documentation)).
- **A command that is written was run.** If a document says a command
  prints something, it does.
- **One home for each fact.** Link to it; do not repeat it. What is true
  of every language is in the global documents; a binding's guide says
  what is particular to it.
- **What does not exist is said**, in
  [`docs/evaluating/`](docs/evaluating/README.md#what-does-not-exist), not
  left for a reader to find.
- Plain words, short sentences, the concrete thing first. KMIP's own names
  in *italics*, as the specification writes them; names of code as the
  code has them.
- Relative links between documents, and they must resolve: a moved
  heading breaks an anchor somewhere else.

## Style

- Prefer one obvious way of doing something. Avoid abstractions that only
  have one user.
- Keep files focused: one KMIP operation per file, one concept per module.
- Error messages should tell the user what to do, in terms of the
  high-level API where possible.
- Commit messages: a short imperative summary line, a blank line, then the
  why.

## Workflow

During the initial build-out, the maintainer commits directly to `master`
(see [decision 0009](docs/decisions/0009-commit-directly-to-master.md)).
Keep each commit self-contained, building and passing all checks.

A contribution from outside comes as a pull request against `master`. It
is licensed under Apache-2.0, like the rest
([licensing](docs/evaluating/licensing.md#the-licence-of-kmipkit)); there
is no contributor agreement to sign.
