# 0018. An error has a kind, and the kind has a number

**Status:** Accepted · 2026-12-08

## Context

`Error` is an enumeration with data: a Rust program reads it with `match`
and has everything. The library is going to be used from other languages
through a C interface, and across it an error is a number, a text and
little else. Without a list of numbers decided once, each binding would
invent its own, and the same failure would be `3` in C and `Timeout` in
Java and something else in Python.

Looking at the errors with that in mind showed one that could not be
classified: `Error::Protocol` was both "the request cannot be written in
this version" (nothing was sent) and "the response is not valid KMIP" (the
server may have done what was asked). Its hint began "if this is the
response". A caller that must decide whether to ask again needs to know
which.

A panic is the other thing that does not cross: in Rust it is an error of
the program; behind C it ends the caller's process.

## Decision

- **`Error::kind()` returns one of twelve `ErrorKind`s, each with a
  number.** The numbers are part of the interface: never changed, never
  reused; a new kind gets the next; zero is not an error. The list and what
  each means is in `docs/diagnostics.md`, and a unit test holds it.
- **The kinds answer what a caller decides by**: can it be fixed in the
  settings, is the server unreachable or slow, was the request wrong, did
  the server refuse. `ErrorKind::nothing_was_sent` says whether asking
  again is safe whatever the operation.
- **`Error::Protocol` is now two**: `Error::InvalidRequest` and
  `Error::InvalidResponse`. There is no conversion from a protocol error to
  a client error any more: every place says which of the two it is.
- **Everything else stays in `Error`**: the *Result Reason* of the server,
  the attributes that could not be read, the hint. The number is the first
  question, not the whole answer; the C interface will give access to the
  rest.
- **The library does not panic on what it reads.** Every explicit panic
  left in it states an invariant of its own code, not something about its
  input, and nine fuzzers (`fuzz/`, `docs/testing.md`) look for the ones
  nobody wrote: an index, an overflow, a recursion. They run in CI on every
  change and every night.

## Consequences

- Code that matched `Error::Protocol` matches one of the two new variants.
- A new `Error` variant must be given a kind: `kind()` has no catch-all, so
  it does not compile until it is.
- A new operation is added to the fuzzer of payloads; `cargo xtask check`
  fails otherwise.
- The fuzzers need a nightly compiler, so `fuzz/` is a project outside the
  workspace, which builds with the stable one.
