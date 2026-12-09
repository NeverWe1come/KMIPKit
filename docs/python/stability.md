# Stability

What can be relied on today, and what can change. The project's releases
and the promises that hold for every language are in
[releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); the C
interface the package is built on has its own page,
[C stability](../c/stability.md), and everything said there holds here.

## Where it stands

| | Today |
|---|---|
| Version | `0.1.0`: `kmipkit.__version__`, and `version` in `pyproject.toml` (`cargo xtask check` fails if they differ). The package's own: the native library has its own version (`kmipkit.library_version()`, `0.1.0` today) and its ABI (`kmipkit.abi_version()`, `1`). |
| Releases | None made yet. The release workflow builds them, tagged `python-vX.Y.Z`: the sdist, and a wheel per platform with the library inside ([releases](../releases.md#what-a-release-contains)), and publishes them to PyPI, from where `pip install kmipkit` takes them ([releases](../releases.md#pypi)). Nothing is on PyPI yet: today the package is installed from a clone, with the library built from the same clone ([install](install.md)). |
| Classifier | `Development Status :: 3 - Alpha`. |
| Changelog | [`bindings/python/CHANGELOG.md`](../../bindings/python/CHANGELOG.md); what exists is under *Unreleased*. |
| Compatibility promise | Semantic Versioning by compatibility. While the version is 0.x, a PATCH never breaks and a MINOR may, saying how in the changelog ([what a version number says](../releases.md#what-a-version-number-says)). Between two releases, names, signatures and behaviour can change from one commit to the next. |
| Maintainers | One. |

## The package and the library

The package describes every function and structure of the native library
to `ctypes` from a table generated from the C headers
([internals](internals.md#how-it-is-made)), for one binary interface of
the library, its ABI (`kmipkit._ffi.KMIP_ABI_VERSION`, `1`). When it loads
a library, it checks that its ABI (`kmip_abi_version()`) is the package's
and that every function it declares is there, and refuses a library of
another ABI or that lacks one (`load_library(check_abi=False)` takes a
library of another ABI anyway;
[troubleshooting](troubleshooting.md#the-library-is-not-found)).

A package and a library work together when they have the same ABI and the
library is the release the package was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)). A wheel of a
release carries such a library inside it. From a clone, **install the
package and build the library from the same checkout**, and rebuild both
together: that is still the simple way to have it. A library that claims
the package's ABI and lays out a structure otherwise (built apart from a
modified source, or loaded with the check turned off) loads and then
reads or writes memory wrongly; nothing can check that.

## What does not change

| What | Why it can be relied on |
|---|---|
| The numbers of `Status` and the exception class of each | The kinds of error of the library, never renumbered ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test checks that every class is in [the exceptions](errors.md). |
| The names and numbers of `kmipkit.constants` | KMIP's, generated from the tables of the specification and named as it names them. They change only if the specification does (KMIP 3.0 is still a draft at OASIS). |
| The names of the operations and fields | The specification's, in snake case; the methods are those of the Rust library. |
| What is sent by default | What KMIP says. What a particular server needs is a setting, off by default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The generated modules match the headers | `cargo xtask python --check` fails in CI if they do not. |

## What is the interface

The public interface is what `kmipkit`, `kmipkit.constants`,
`kmipkit.operations`, `kmipkit.vendors`, `kmipkit.errors` and `kmipkit.aio`
export (their `__all__`), and what this guide describes. The modules whose
name starts with `_` (`_ffi`, `_library`, `_convert`, `_values`, `_life`,
`_names`, `_core`) are not part of it, nor is anything else with a leading
`_`.

What may grow without breaking a program written for today:

- **Constants and members of enumerations**, as KMIP adds them. A response
  can hold a number that has no member yet: responses give plain `int`s
  for that reason.
- **Fields of requests and responses**, at the end, with a default. Pass
  arguments by keyword (methods of operations only accept keywords).
- **Kinds of `Status` and kinds of `Event`**: treat one you do not know as
  a failure, or ignore the event.
- **Settings**, with a default that keeps today's behaviour.

## Python versions

Python 3.10 and later, as `requires-python` says; CI tests the oldest and
the newest, 3.10 and 3.15 ([install](install.md#where-it-is-tested)). There
is no policy yet for when a version stops being supported. The
free-threaded build is not tested.

## What does not exist

Said here so that nobody looks for it:

- A release (the release workflow exists, builds the wheels and publishes
  them to PyPI; none has been made yet), a package on PyPI.
- A deprecation policy before 1.0 (from 1.0 on, what is deprecated is said
  one MINOR before it is removed), or a list of what changed between two
  commits other than the commit log; the changelog lists what changes
  between releases.
- A pure-Python implementation, or one that does not need the native
  library.
