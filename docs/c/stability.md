# Stability of the C ABI

Part of the [C guide](../c-abi.md). What can be relied on today, what can
change, and how the header was written to grow. The project's releases
and the promises that hold for every language are in
[governance](../evaluating/governance.md#releases-and-versions).

## Where it stands

| | Today |
|---|---|
| Version | `0.1.0`: `kmip_library_version()`, and `Version` in `kmipkit.pc`. Its own line, released as `c-vX.Y.Z` ([releases](../releases.md)). |
| ABI | `1`: `KMIP_ABI_VERSION` in `kmipkit.h`, `kmip_abi_version()` in the library. |
| Releases | Built by CI: an archive per platform with the headers, the shared and the static library and `kmipkit.pc`, with checksums, SBOM and provenance ([what a release contains](../releases.md#what-a-release-contains)). None made yet: until then the library is built from a clone ([building](building.md)). No package for a system. |
| Changelog | [`crates/kmipkit-ffi/CHANGELOG.md`](../../crates/kmipkit-ffi/CHANGELOG.md). |
| Compatibility promise | The ABI number, below. The API (names, what a function does) may still change in a 0.x MINOR release, and its changelog says how. |

## The ABI number

`KMIP_ABI_VERSION` is the version of the binary interface the header
describes, and `kmip_abi_version()` that of the library that runs. They
are integers, and **the number changes only when a program compiled
against the older header could misbehave with the newer library**: a
function removed or with another signature, a structure changed other
than by a field added at the end of one that starts with `size`, a field
added to a response or to another structure without `size` the program
allocates, a number of `kmipkit.h` changed. Adding a function, a status, a
constant or such a field keeps it. The rule in full is in
[releases](../releases.md#the-abi-of-the-c-library), and the reasons in
[decision 0021](../decisions/0021-versions-and-releases.md).

A program can check it before anything else:

```c
if (kmip_abi_version() != KMIP_ABI_VERSION) {
    fprintf(stderr, "kmipkit_c has ABI %u, this program was built for %u\n",
            (unsigned)kmip_abi_version(), (unsigned)KMIP_ABI_VERSION);
    exit(1);
}
```

A program of ABI *N* runs with a library of ABI *N* that is the release
its header came from or newer. An older library of the same ABI may lack
a function the program calls (the loader refuses to start it) or ignore a
field it sets.

The installed shared library is named for the ABI: `make install` puts
the library in `libkmipkit_c.so.1`, which is also its soname, with
`libkmipkit_c.so` as a link to it (on macOS, `libkmipkit_c.1.dylib`). A
program linked against it asks the system's loader for
`libkmipkit_c.so.1`, so it never gets a library of another ABI; two
releases of one ABI replace each other.

What holds the number: `cargo xtask ffi` writes the interface as a list
to `crates/kmipkit-ffi/abi.txt` (CI fails if it is not current, so every
change of the ABI shows in review), and the release of the C library
fails if that list breaks the one of the last release under the same
number (`cargo xtask ffi --since`). The Java, Python and Go bindings
refuse a library of another ABI ([configuration](../configuration.md#loading-the-library-bindings)).

## What does not change

These are fixed already, and a test or a generator holds each:

| What | Why it can be relied on |
|---|---|
| The numbers of the statuses 1 to 12 | They are the numbers of the kinds of error of the library: never changed, never used again; a new kind gets the next number ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test holds the list. |
| The numbers and names of the constants of `kmipkit_constants.h` | They are KMIP's: generated from the tables of the specification, and named as it names them ([codegen.md](../codegen.md)). They change only if the specification does. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The header and the library agree | Both are generated from the same Rust source by `cargo xtask ffi`, and CI fails if the committed headers are not what it generates. |
| The header is valid C99 and C++11 | The tests compile it as C11, C++11 and C++17, with every warning an error. As C99 it was compiled by hand (`-std=c99 -Wpedantic`); no test does it. |

## What holds from the first release

What [decision 0019](../decisions/0019-the-c-abi.md) planned, kept by the
ABI number: within one ABI,

- the numbers of the statuses and of the constants never change;
- a function keeps its name and its signature;
- a structure only grows at its end, and only one that starts with `size`
  (or `kmip_event`, which the library only lends).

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

Four kinds of structure do not have what the ones above have. A change
to one of them is a change of the ABI number:

- **A response has no `size`.** The library writes the whole structure
  as it knows it. If a response gains a field, as responses do when KMIP
  adds one, a program compiled against the older, shorter structure has
  memory written past its end. The requests are protected against this;
  the responses are not.
- **`kmip_retry`, `kmip_vendor`, `kmip_transport` and `kmip_handler`
  have no `size`** either. They cannot grow without breaking programs
  compiled before.
- **`kmip_event` is read by the program** and filled by the library, so
  it can grow at its end without harm (and without a new ABI), as long as
  programs are not compiled with a newer header than the library they run
  with: the rule "the release of the header or newer".
- **The `static inline` functions of `kmipkit_operations.h`** are
  compiled into the program. They only call `kmip_send`, `kmip_batch_add`,
  `kmip_batch_get` and `kmip_async_send` with the number of the
  operation, so they do not add to what can break.

Between two commits of `master` the ABI may break more than once before
the number moves (it moves once per release). A program built from a
clone is still best compiled against the headers of the same commit as
the library it runs with.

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

- A package for a system or for a C package manager (vcpkg, Conan); a
  CMake package to find the library with (`pkg-config` is what there
  is).
- A symbol version script, or a way to have two versions of the library
  in one process.
- A deprecation policy before 1.0 ([support](../releases.md#what-is-supported)).
- A C++ wrapper: the header is C, and compiles as C++.
