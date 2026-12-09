# Stability of the C ABI

Part of the [C guide](../c-abi.md). What can be relied on today, what can
change, and how the header was written to grow. The project's releases
and the promises that hold for every language are in
[governance](../evaluating/governance.md#releases-and-versions).

## Where it stands

| | Today |
|---|---|
| Version | `0.1.0`: `kmip_library_version()`, and `Version` in `kmipkit.pc`. |
| Releases | None. No tag, no package for any system, no binary to download: the library is built from a clone of the repository ([building](building.md)). |
| Changelog | None. The history is the commit log. |
| Compatibility promise | None before a first release: functions, structures and their layout can change from one commit to the next. |

So a version of the library is a commit, and **a program is compiled
against the headers of the same commit as the library it runs with.**
Before a first release, nothing checks that for you: a program compiled
against an older header and run with a newer shared library may misread
a structure.

The shared library that `make install` installs is named
`libkmipkit_c.so.0.1.0`, and programs look for `libkmipkit_c.so.0` (on
macOS, `libkmipkit_c.0.dylib`). The `0` is the first number of the
version. It says nothing yet about compatibility: while there is no
release, two builds with the same name can differ.

## What does not change

These are fixed already, and a test or a generator holds each:

| What | Why it can be relied on |
|---|---|
| The numbers of the statuses 1 to 12 | They are the numbers of the kinds of error of the library: never changed, never used again; a new kind gets the next number ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test holds the list. |
| The numbers and names of the constants of `kmipkit_constants.h` | They are KMIP's: generated from the tables of the specification, and named as it names them ([codegen.md](../codegen.md)). They change only if the specification does. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The header and the library agree | Both are generated from the same Rust source by `cargo xtask ffi`, and CI fails if the committed headers are not what it generates. |
| The header is valid C99 and C++11 | The tests compile it as C11, C++11 and C++17, with every warning an error. As C99 it was compiled by hand (`-std=c99 -Wpedantic`); no test does it. |

## What is meant to hold from the first release

[Decision 0019](../decisions/0019-the-c-abi.md) says what the ABI will
keep once there is a release. It is the plan, not yet a promise:

- The numbers of the statuses and of the constants never change.
- A function keeps its name and its signature.
- A structure only grows at its end.

## Written to grow without breaking

**Structures the program fills start with their size.** Every request,
`kmip_options`, `kmip_listener_options`, `kmip_call` and `kmip_naming`
has `size` as its first field, set by its `_INIT` macro. The library
reads only as many bytes as `size` says and takes the rest as zero, and
zero always means "not given". So a field added at the end of one of
these structures does not break a program compiled before it existed.

**Statuses can be added.** A program should treat a status it does not
know as a failure about which nothing is known
([errors](errors.md#every-status)).

**Constants can be added**, as KMIP adds tags and values. A field of a
response can hold a number the header the program was compiled with has
no name for.

**Events can be added.** A trace function should ignore a `kind` it does
not know.

**The asynchronous pool is optional.** A library built without it has
none of the `kmip_async_*` functions, and a program that includes the
header then defines `KMIP_NO_ASYNC`
([building](building.md#without-the-asynchronous-pool)).

## What is not protected today

Four kinds of structure do not have what the ones above have. They are
the reason the rule "the headers of the same commit" matters:

- **A response has no `size`.** The library writes the whole structure
  as it knows it. If a response gains a field, as responses do when KMIP
  adds one, a program compiled against the older, shorter structure has
  memory written past its end. The requests are protected against this;
  the responses are not.
- **`kmip_retry`, `kmip_vendor`, `kmip_transport` and `kmip_handler`
  have no `size`** either. They cannot grow without breaking programs
  compiled before.
- **`kmip_event` is read by the program** and filled by the library, so
  it can grow at its end without harm, as long as programs are not
  compiled with a newer header than the library they run with.
- **The `static inline` functions of `kmipkit_operations.h`** are
  compiled into the program. They only call `kmip_send`, `kmip_batch_add`,
  `kmip_batch_get` and `kmip_async_send` with the number of the
  operation, so they do not add to what can break.

There is also no way to ask the library which layout it was built with:
`kmip_library_version()` gives the version of the library, which is the
same `0.1.0` at every commit so far.

## KMIP versions

The header has every operation, field, tag and value of KMIP 2.0, 2.1 and
3.0. KMIP 3.0 is still a draft at OASIS: what the library has of it
follows the draft, and will follow the standard if it changes, which can
change names and numbers of what only 3.0 has.

## Platforms and compilers

What is built and tested, and where, is in
[platforms](../platforms.md); what a program needs is in
[building](building.md#what-you-need).

## What does not exist

Said here so that nobody looks for it:

- A release, a tarball, or a package for a system or for a C package
  manager (vcpkg, Conan); a CMake package to find the library with
  (`pkg-config` is what there is).
- A symbol version script, or a way to have two versions of the library
  in one process.
- A deprecation policy, or a list of what changed between two commits
  other than the commit log.
- A C++ wrapper: the header is C, and compiles as C++.
