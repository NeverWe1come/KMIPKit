# Versions and releases

What a version of KMIPKit means, what a release contains and how to check
a download, how releases are made, and what is supported. The reasons are
in [decision 0021](decisions/0021-versions-and-releases.md). (How the
library handles the versions *of KMIP* is another page:
[versioning.md](versioning.md).)

## Where it stands

| | Today |
|---|---|
| Versions | Each published package has its own, all `0.1.0`. |
| Releases | Built by CI ([`release.yml`](../.github/workflows/release.yml)); none made yet. The first release of each package is made by hand. |
| Registries | None: nothing on crates.io, Maven Central or PyPI yet ([Registries](#registries)). The Go module is fetched from the repository by its tag. |
| Changelogs | One per package, each with what exists under *Unreleased*. |
| ABI of the C library | `1` (`KMIP_ABI_VERSION`). |

## Five packages, five versions

| Package | What it is | Version in | Tag | Changelog |
|---|---|---|---|---|
| `rust` | The crate `kmipkit` | [`crates/kmipkit/Cargo.toml`](../crates/kmipkit/Cargo.toml) | `rust-vX.Y.Z` | [CHANGELOG](../crates/kmipkit/CHANGELOG.md) |
| `c` | The C library `kmipkit_c`: crate `kmipkit-ffi`, its headers, prebuilt libraries | [`crates/kmipkit-ffi/Cargo.toml`](../crates/kmipkit-ffi/Cargo.toml) | `c-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-ffi/CHANGELOG.md) |
| `java` | The jar `io.github.kmipkit:kmipkit` | [`bindings/java/pom.xml`](../bindings/java/pom.xml) | `java-vX.Y.Z` | [CHANGELOG](../bindings/java/CHANGELOG.md) |
| `python` | The package `kmipkit` | [`bindings/python/pyproject.toml`](../bindings/python/pyproject.toml) and `__version__` | `python-vX.Y.Z` | [CHANGELOG](../bindings/python/CHANGELOG.md) |
| `go` | The module `github.com/NeverWe1come/KMIPKit-Final/bindings/go` | [`bindings/go/version.go`](../bindings/go/version.go) (`ModuleVersion`) | `bindings/go/vX.Y.Z` | [CHANGELOG](../bindings/go/CHANGELOG.md) |

The Go tag has the module's directory in front because Go requires it of a
module that is not at the root of its repository:
`go get github.com/NeverWe1come/KMIPKit-Final/bindings/go@v0.1.0` looks
for the tag `bindings/go/v0.1.0`. The other crates of the workspace
(xtask, the test server, the verification) are not published, keep the
workspace's version and are never tagged.

`cargo xtask release versions` prints the five, and `cargo xtask check`
fails if Python's two versions differ or a released package's version has
no section in its changelog.

## What a version number says

Semantic Versioning, by **compatibility**, not by importance:

| Part | Moves when | Examples |
|---|---|---|
| MAJOR | A program that uses the package must change: a name, a signature or a behaviour it relied on. | A method removed; a default changed. |
| MINOR | Something is added and nothing breaks. | A new operation, a new setting, **the support of another KMIP version** (never a MAJOR by itself). |
| PATCH | A fix. | A wrong field read; a crash. |

While a package is **0.x**, a MINOR may break (as SemVer allows) and a
PATCH never does. 1.0 is when the interface is settled.

Which KMIP versions a release speaks is not in its number. It is here:

| Release | KMIP |
|---|---|
| Every package, 0.1.x | 2.0, 2.1, 3.0 (as in the OASIS draft) |

## The ABI of the C library

The C library has, besides its version, the number of its **binary
interface**: `KMIP_ABI_VERSION` in `kmipkit.h` (what a program was compiled
against) and `kmip_abi_version()` (what the library that runs has).

It changes **only** when a program compiled against an older header could
misbehave with the newer library:

| Change | Breaks the ABI? |
|---|---|
| A function added; a structure, status, constant or event kind added | No |
| A field added **at the end** of a structure that starts with `size` (requests, `kmip_options`, `kmip_listener_options`, `kmip_call`, `kmip_naming`, `kmip_settings`, `kmip_retry`, `kmip_vendor`, `kmip_transport`, `kmip_handler`) | No: the library reads no more than `size` says, and writes no more into a `kmip_settings` it fills (in a list of `kmip_vendor`, it steps by `size`) |
| A field added **at the end** of a response or `kmip_buffer` (they start with `size` too) | No: the library writes no more than `size` says |
| A field added at the end of `kmip_event` or `kmip_profile_entry` | No: the library allocates them, lends them and sets their `size` |
| A function removed, renamed, or with another signature | **Yes** |
| Any change to a value held inside a structure (`kmip_bytes`, `kmip_id`, `kmip_data`, the lists: no `size`) | **Yes** |
| A field inserted, removed, reordered or retyped in any structure | **Yes** |
| A number of `kmipkit.h` changed or removed | **Yes** |
| KMIP's numbers (`kmipkit_constants.h`), the `static inline` functions | Not part of it |

A program of ABI *N* runs with a library of ABI *N* that is **the release
its header came from or newer**. An older library of the same ABI may not
have a function the program calls (the loader says so) and ignores a
field it does not know.

What holds it:

- `crates/kmipkit-ffi/abi.txt` is the interface the headers describe, as a
  list, written by `cargo xtask ffi` (CI fails if it is not current). A
  change to it is a change of the ABI, visible in review.
- `cargo xtask ffi --since <old abi.txt>` fails if the interface breaks
  the old one and `KMIP_ABI_VERSION` is the same. The release workflow
  runs it against the `abi.txt` of the last C release; `cargo xtask ffi`
  warns when a change breaks the previous headers.
- The installed library is named for it: `libkmipkit_c.so.<abi>`
  (macOS `libkmipkit_c.<abi>.dylib`) is its file and its soname, so a
  program asks the system's loader for a library of its ABI.
- Every binding checks it when it loads the library:

| Binding | Knows | A library of another ABI | Turn the check off |
|---|---|---|---|
| Java | `Abi.ABI_VERSION` | `UnsatisfiedLinkError` on every use, naming the file and both numbers | `-Dkmipkit.library.checkAbi=false` |
| Python | `kmipkit._ffi.KMIP_ABI_VERSION` | `OSError` from `load_library()` (or the first use), naming the file and both numbers | `load_library(check_abi=False)` |
| Go | `kmipkit.ABI` (the header it was compiled with) | The program stops when it starts (a panic in the package's `init`), naming the file and both numbers | None: build the program against the library's headers |

Each still gives the library's version for information:
`Kmip.libraryVersion()`, `kmipkit.library_version()`,
`kmipkit.LibraryVersion()`; and the ABI it loaded: `Kmip.abiVersion()`,
`kmipkit.abi_version()`, `kmipkit.ABIVersion()`. The settings are in
[configuration](configuration.md#loading-the-library-bindings).

To change the ABI: give `KMIP_ABI_VERSION` the next number in
`crates/kmipkit-ffi/src/item.rs`, run `cargo xtask ffi` and the binding
generators, and say so in the C changelog. Once per release is enough:
several breaking commits between two releases share one new number.

## Which packages a change releases

A change releases the package it changes, and no other: a fix in the Java
binding is a PATCH of Java alone. Two cases need a second package:

- **A fix of the Rust core or of the C library that Python users need**:
  the wheels carry `kmipkit_c` inside them, so it is a release of the C
  library *and* a PATCH of the Python package, whose wheels are built
  again with it. (The Rust crate too, if the fix is in its code.)
- **A new ABI**: the bindings are generated for one ABI. A C release with
  a new ABI is followed by a release of each binding generated for it.

The jar and the Go module carry no native code: a fix of the library
alone reaches their users through the C release.

## What a release contains

Every release has the section of its changelog as notes, `SHA256SUMS`
over its files, and a [build provenance
attestation](#checking-a-download) of each file. Built by the release
workflow from the tagged commit, after the tests of that commit passed.

| Package | Files |
|---|---|
| `rust` | `kmipkit-X.Y.Z.crate` (what `cargo package` makes; `cargo publish` would upload it); `kmipkit-X.Y.Z.cdx.json`, the SBOM (CycloneDX). |
| `c` | One archive per platform, `kmipkit_c-X.Y.Z-<platform>.tar.gz` (`.zip` on Windows): `include/` (the three headers), the shared and the static library, `lib/pkgconfig/kmipkit.pc` (it finds the rest from where it is: unpack anywhere), `LICENSE`, `CHANGELOG.md`, a `README.txt`. Two SBOMs: `kmipkit_c-X.Y.Z-system-openssl.cdx.json` (Linux) and `-vendored-openssl.cdx.json` (macOS, Windows). |
| `java` | `kmipkit-X.Y.Z.jar`, `-sources.jar`, `-javadoc.jar` and the pom. No native library inside: it needs the C library. |
| `python` | The sdist (no native library) and a wheel per platform carrying `kmipkit_c` in `kmipkit/_lib/`; the SBOM of that library. |
| `go` | The tag and the notes: which C release, and which ABI, it needs. Go fetches the module by its tag. |

The platforms of the C library and of the wheels:

| Platform | Built on | Runs on | Wheel tag |
|---|---|---|---|
| `linux-x86_64` | AlmaLinux 9 | glibc 2.34 or newer with OpenSSL 3 (RHEL 9, Debian 12, Ubuntu 22.04 and newer) | `manylinux_2_34_x86_64` |
| `linux-aarch64` | AlmaLinux 9, on an arm64 runner | the same | `manylinux_2_34_aarch64` |
| `macos-arm64` | macOS 15 | macOS 11 or newer | `macosx_11_0_arm64` |
| `macos-x86_64` | macOS 15, cross-compiled | macOS 11 or newer | `macosx_11_0_x86_64` |
| `windows-x86_64` | Windows Server 2025, MSVC | Windows 10 or newer | `win_amd64` |

Each C build is tried before it is kept: a C program is compiled against
the archive with its `kmipkit.pc` and run (Windows: the DLL is loaded and
asked its ABI). The x86-64 wheel for Linux is installed in a fresh virtual
environment and imported, and `auditwheel` checks the Linux wheels' tags.

### OpenSSL in the prebuilt libraries

TLS is OpenSSL's ([decision 0008](decisions/0008-tls-with-openssl.md)), and
a prebuilt library has to take it from somewhere:

| | OpenSSL | Why | What it costs |
|---|---|---|---|
| Linux archives | The system's, `libssl.so.3`, linked dynamically | What every library of a Linux system does: the distribution's security updates apply at once, and its FIPS provider and configuration are used. | The system must have OpenSSL 3 (all those in the table above do). |
| macOS and Windows archives | Built into the library (feature `vendored-openssl`, the OpenSSL that `Cargo.lock` pins in `openssl-src`) | Neither system has an OpenSSL a library can link: macOS has none, Windows has none. A library that depends on Homebrew's or on an installer's would not load elsewhere. | A vulnerability of OpenSSL is fixed only by a new release of `kmipkit_c` (a PATCH, built with the fixed `openssl-src`). No FIPS provider. |
| Python wheels, every platform | Built in | What Python's packaging expects of a wheel (the `manylinux` rules do not allow linking `libssl`), and what other wheels that use OpenSSL do. | The same as above, for the Python package too. |

A library built from source (`make install`, `cargo build`) links the
system's OpenSSL unless `FEATURES="async vendored-openssl"` is given, on
every system ([C building](c/building.md)). When OpenSSL publishes an
advisory that affects TLS clients, the maintainer releases a PATCH of the
C library and of the Python package with the fixed version.

## Checking a download

Every file of a release is listed in its `SHA256SUMS`, and has an
attestation, signed by GitHub, that says which workflow run of this
repository built it from which commit:

```sh
# The checksum (on macOS: shasum -a 256 -c --ignore-missing SHA256SUMS)
sha256sum --check --ignore-missing SHA256SUMS

# Where it was built, with the GitHub CLI
gh attestation verify kmipkit_c-0.1.0-linux-x86_64.tar.gz \
  --repo NeverWe1come/KMIPKit-Final
```

`gh attestation verify` succeeds only for a file built by a workflow of
this repository, and prints the workflow and the commit. The SBOM lists
every crate compiled into the file, with its version and licence.

## Making a release

A release is one commit to `master`, and CI does the rest.

1. In that commit, for each package to release: its version bumped by
   SemVer (in the file of the table above; for Python, `pyproject.toml`
   and `__version__` together), and the lines under *Unreleased* in its
   changelog moved under `## [X.Y.Z] - YYYY-MM-DD`, with an empty
   *Unreleased* left on top. For a C release, the ABI number if the
   interface broke.
2. `cargo xtask check` and the usual checks
   ([CONTRIBUTING](../CONTRIBUTING.md#local-checks)); push.
3. When CI, Java, Python, Go and Dependencies have all succeeded on that
   commit, the release workflow tags each package whose version has no tag
   yet and has been released before, builds its files and makes its
   GitHub release. A package whose version did not change, or is already
   tagged, is left alone; a run that finds its tags made does nothing.

**The first release of a package** is not made by itself (a package that
has never been tagged is skipped, so that nothing is released by
accident). It is made by hand, from `master`, after step 2:

```sh
# A dry run: builds everything and keeps the files as artifacts of the run.
gh workflow run release.yml -f package=all -f publish=false

# The release: the same, and the tags and the GitHub releases.
gh workflow run release.yml --ref master -f package=c -f publish=true
```

A dry run can be started on any branch, and checks nothing about the other
workflows; a run with `publish` must be on `master`, and every required
workflow must have succeeded on its commit. Its summary says, for each
package, its version, its last release and what the run did.

## Registries

Not yet. What each needs before the release workflow can publish to it
(the place for each is marked in [`release.yml`](../.github/workflows/release.yml)):

| Registry | What is needed | How it would publish |
|---|---|---|
| crates.io | An account owning the name `kmipkit`; trusted publishing configured for this repository and `release.yml`. | `cargo publish -p kmipkit --locked`, with the token of crates.io's trusted publishing. |
| Maven Central | A namespace (`io.github.kmipkit` needs the GitHub organisation `kmipkit`, or another group id); a GPG key; a Central Portal token. The pom needs the Central Portal's publishing plugin and signing. | `mvn deploy`, with the key and token as secrets of a protected environment. |
| PyPI | A project `kmipkit`; trusted publishing configured for this repository, `release.yml` and an environment `pypi`. | `pypa/gh-action-pypi-publish` over the sdist and the wheels, with no password. |
| Go | Nothing: the Go module proxy reads the tag. | — |

Until then: the crate and the jar are attached to their releases, the
wheels can be installed from the release with `pip install <url of the
wheel>`, and the Go module is `go get`-able by its tag.

## What is supported

While the packages are 0.x:

- **The latest release of each package** gets fixes. A fix is a new PATCH
  of the latest MINOR; there are no backports to older MINORs, and no
  long-term branch ([governance](evaluating/governance.md#support)).
- **A security fix** (of KMIPKit, or of the OpenSSL built into the macOS,
  Windows and Python files) is released as soon as it is ready, as a PATCH
  of every package that carries it.
- **Compatibility**: a PATCH never breaks; a MINOR may, and its changelog
  says how under *Changed* or *Removed*. The ABI number says whether
  binaries still fit, whatever the version.
- From 1.0 on, the rules of SemVer hold in full, and what is deprecated is
  said one MINOR before it is removed.
