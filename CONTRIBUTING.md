# Contributing to KMIPKit

Thank you for helping. KMIPKit aims to be a KMIP client that anyone can read,
audit and extend, so the rules below favour clarity over cleverness.

## Before you start

1. Read [`docs/architecture.md`](docs/architecture.md) to see where things live.
2. Read [`docs/versioning.md`](docs/versioning.md): every change touches KMIP
   versions somehow, and there are strict rules about where version-specific
   logic may go.
3. Skim the [decision records](docs/decisions/) to learn why things are the way
   they are. If you want to change one of those decisions, propose a new record.

## The specification is the source of truth

- Behaviour must follow the OASIS KMIP specification, not another
  implementation. Cite the section you implement in the doc comment, for every
  version it applies to (for example `KMIP 2.1 §6.1.11, KMIP 3.0 §6.1.12`).
- When the specification is ambiguous or contradicts itself, document the
  choice in the code and, if it affects behaviour, in a decision record.

## Hard rules

These are checked by CI; a pull request or commit that breaks them will not be
accepted.

- **No hand-written protocol constants.** Tags, enumeration values and mask bits
  come from the generated code in `crates/kmipkit/src/**/generated/`. Write
  `Tag::UniqueIdentifier`, never its number. `cargo xtask check` enforces this
  for tags; reviewers enforce it for everything else.
- **No generated code edited by hand.** Change the extracted tables in `spec/`
  or the generator in `crates/xtask`, then regenerate.
- **No `unsafe`** in the library (`unsafe_code` is forbidden).
- **Every public item is documented.**
- **Code written for one server says so.** Anything done only because a
  particular server or device departs from the specification carries an
  `INTEROP` note where it is done: date, server and version, change, reason
  and what the standard says. The format is in
  [`docs/interop.md`](docs/interop.md#marking-code-written-for-a-server);
  reviewers enforce it.
- **Nothing read from the other end makes the library panic.** A panic
  (`unwrap`, `expect`, an index) is only for what the code itself
  guarantees; what a server sends ends in an `Error`. The fuzzers in
  [`fuzz/`](fuzz/README.md) look for the exceptions.
- **An error has a kind.** A new variant of `Error` gets an `ErrorKind`; a
  new kind gets the next number and never another's
  ([decision 0018](docs/decisions/0018-errors-have-a-kind-with-a-number.md)).
- **What Rust can do, C can do.** The C ABI is the whole library
  ([docs/c-abi.md](docs/c-abi.md)). Something new in the public API is
  reachable from C in the same change: an operation, by running
  `cargo xtask ffi`; a setting, a field in `kmip_options`; anything else, a
  function in `crates/kmipkit-ffi` with its test in `tests/c/abi.c`. The
  headers are generated: never edited
  ([decision 0019](docs/decisions/0019-the-c-abi.md)).
- **What C can do, the bindings can do.** After `cargo xtask ffi`, run
  `cargo xtask java`, `cargo xtask python` and `cargo xtask go`: an
  operation or a constant reaches the three without writing a line. A new
  function of the ABI gets its wrapper in each runtime, with its test
  ([decision 0020](docs/decisions/0020-the-bindings.md)).
- **What the client decides is a setting.** A timeout, a number of attempts,
  a size: if the value is the program's to choose, it has a reasonable
  default, a method on the builder, a row in
  [`docs/configuration.md`](docs/configuration.md) and a test in
  `tests/settings.rs`
  ([decision 0017](docs/decisions/0017-client-decisions-are-settings.md)).
- **Tests are never disabled silently.** No `#[cfg(any())]`, no commented-out
  tests. A known failure is marked `#[ignore = "reason and tracking note"]`.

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

CI also runs the tests on macOS and Windows and checks the dependencies
against `deny.toml` (`cargo deny check`, if you have
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)); see
[`docs/testing.md`](docs/testing.md#continuous-integration).

## Style

- Prefer one obvious way of doing something. Avoid abstractions that only have
  one user.
- Keep files focused: one KMIP operation per file, one concept per module.
- Error messages should tell the user what to do, in terms of the high-level
  API where possible.
- Commit messages: a short imperative summary line, a blank line, then the why.

## Workflow

During the initial build-out, changes are committed directly to `master`
(see [decision 0009](docs/decisions/0009-commit-directly-to-master.md)). Keep
each commit self-contained, building and passing all checks.
