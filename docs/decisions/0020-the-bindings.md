# 0020. The bindings: a generated layer and a small runtime over the C ABI

**Status:** Accepted · 2026-12-08

## Context

The C ABI ([0019](0019-the-c-abi.md)) is complete, and Java, Python and Go
are to have the library. The same was asked of each as of C: everything
Rust can do, with its documentation, its examples and its verification of
a server.

Three things could go wrong with three bindings. Each could grow its own
copy of KMIP (tags, enumerations, the fields of every operation) and drift.
Each could need a compiler and glue code of its own to reach C, which is
one more thing to build on every system. And each could behave a little
differently, so that a report of a server depends on the language it was
made with.

## Decision

- **Every binding is on the C ABI and nothing else.** No binding reads the
  Rust crate or reimplements any of it: what the ABI cannot do is added to
  the ABI, for all.
- **The language's own way to call C, with no glue code**: the Foreign
  Function & Memory API in Java (so Java 22 or later, and no JNI), `ctypes`
  in Python (so a pure Python package), cgo in Go. No binding has a
  dependency outside its standard library.
- **What KMIP defines is generated.** `cargo xtask java`, `python` and `go`
  write the request and the response of each operation, the tags, the
  enumerations, the masks, the vendors' constants and the layout of the C
  structures, from the generated C headers and `spec/`. Each has `--check`,
  which CI runs. Nothing of KMIP is typed by hand in a binding.
- **What is written by hand is a small runtime** in the idiom of the
  language: finding the library, clients and pools that close (`close()`
  with try-with-resources, `with`, `Close()`) with the collector as a safety
  net, errors as the language's own with the kind, the status and the hint,
  the asynchronous pool as `CompletableFuture`, `asyncio` and channels with
  `context.Context`.
- **Values are copied out of C.** An item, a response, the results of a
  batch are values of the language; native memory lives inside one call and
  what held a secret is erased. Only what is a connection is a handle.
- **The names are Rust's**, in the case of each language
  (`validate_request`, `validateRequest`, `ValidateRequest`). Where a name
  is taken (in Go, `Pool.Get` is the *Get* operation) the binding says so in
  its guide. In the hints of errors, the names of C functions are shown as
  the names of the binding.
- **Each has the verification battery**, in `verifications/<language>`, and
  it must give the numbers of the Rust one against the same server.
- **One program serves the tests of all**: `crates/kmipkit-test-server`,
  the fake servers of the Rust tests.

## Consequences

- An operation added to the library reaches the three bindings by running
  three commands; a function added to the ABI needs a wrapper in each
  runtime.
- A binding needs the shared library at run time. Packages that carry it
  (a wheel per platform, a jar with the natives) are possible and not made
  yet; nothing is published.
- Java 22 is a high floor. JNI would lower it and cost a C file to build on
  every system; the choice can be revisited if the floor turns people away.
- The Go binding needs a C compiler, as all cgo does; on Windows that is
  MinGW against a library built by MSVC.
- The verification batteries are four more copies of the same checks. A
  check added to the Rust one is added to each; the counts of the reports
  are what tells when one was forgotten.
