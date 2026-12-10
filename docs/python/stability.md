# Stability

What can be relied on today, and what can change. The project's releases
and the promises that hold for every language are in
[releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); the C
interface the package is built on has its own page,
[C stability](../c/stability.md), and everything said there holds here.

## Current status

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
`kmipkit.operations`, `kmipkit.structures`, `kmipkit.vendors`,
`kmipkit.errors` and `kmipkit.aio` export (their `__all__`), and what this guide describes. The modules whose
name starts with `_` (`_ffi`, `_library`, `_convert`, `_values`, `_life`,
`_names`, `_core`, `_shortcuts`, `_vendor_cosmian`) are not part of it, nor is anything else with a leading
`_`.

## What can change

Everything else, in a MINOR release while the version is 0.x: the names of
classes, methods and keyword arguments, what an argument takes, the fields
of a response, the exception classes. The shape (a request and a response
dataclass per operation, a method per operation with the fields as keyword
arguments, the shortcuts named as the Rust client's calls, one `KmipError`
with a kind) is what the examples and the other four languages are built
on; that is a reason to expect it to stay, not a promise.

The generated classes follow the C header. A field added to an operation
there is one more keyword argument of its method and its request class,
which breaks nothing for a program that passes them by keyword, and one
more field of its response, which breaks only code that builds a response
itself with positional arguments or unpacks it with `dataclasses.astuple`.
Read responses by their fields, `response.unique_identifier`, and such a
change passes unseen.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

## How the interface grows without breaking

| What may be added | What a program does about it |
|---|---|
| A value of an enumeration of KMIP, or a vendor's | Nothing: a response gives plain `int`s, so a number with no member yet is received as it is, and `value_name` returns `None` for it. |
| A field of a request or a response | Pass fields by keyword: the methods of operations take only keywords, but for the arguments of the Rust call that the 24 shortcuts take first, by position or by name, in Rust's order ([shortcuts](shortcuts.md#starting-calls)). New fields come with a default. |
| A kind of error (`Status`) | A kind of a newer native library that this package does not know is raised as an `InternalError`, of kind `Status.INTERNAL`. Catch `KmipError` last, as [what to catch](errors.md#what-to-catch) does, and a new subclass is caught too. |
| A kind of event of the trace | `Event.kind` is a plain `int` for a kind this package has no `EventKind` member for: ignore what you do not know. |
| A setting | A new field of `Options`, `Call`, `Batch` and `Settings`, with a default that keeps today's behaviour. |
| A [shortcut](shortcuts.md), or a keyword of one | A new method or keyword argument; nothing changes for what exists. |

```python
from kmipkit import KmipError, ServerError, TimeoutFailure


def advice(error: KmipError) -> str:
    if isinstance(error, TimeoutFailure) or error.is_connection_failure:
        return "the server may be down: try later"
    if isinstance(error, ServerError):
        return f"the server refused: {error.result_message}"
    return error.message
```

## Upgrading from one commit to another

There is no migration guide because there is nothing yet to migrate from.
Once there are releases, the changelog says what a MINOR changed or
removed. Until then:

1. Stay at a commit, and write down which (`git rev-parse HEAD`, or the
   commit in the Git address: [install](install.md#installing-the-package)).
2. To move, read `git log <old>..<new> -- bindings/python crates/kmipkit-ffi crates/kmipkit`
   in the clone: the commit messages say what changed, and
   [`bindings/python/CHANGELOG.md`](../../bindings/python/CHANGELOG.md)
   lists what changed for this package, with what breaks marked
   **Breaking**.
3. Install the package and build the library again, both from the new
   commit. mypy (`--strict` finds the most) finds what was renamed. What
   it cannot find is a change of behaviour, and those are the commits to
   read: a default, what is retried, what is validated.
4. Deploy the new package and the new native library together, never one
   of them alone ([the package and the library](#the-package-and-the-library)).
   Once there are releases, a newer release of `kmipkit_c` of the same ABI
   can replace the library alone: that is how a fix of the library reaches
   a program ([releases](../releases.md#which-packages-a-change-releases)).
5. Run the program against your server before trusting it. The library is
   tested against one real server
   ([what was tested](../interop.md#servers-tested)); yours may be another.

A program that keeps the package behind an interface of its own has one
place to change
([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## Python versions

Python 3.10 and later, as `requires-python` says; CI tests the oldest and
the newest, 3.10 and 3.15 ([install](install.md#where-it-is-tested)). There
is no policy yet for when a version stops being supported. The
free-threaded build is not tested.

## Known gaps

Said here so that nobody looks for it:

- A release (the release workflow exists, builds the wheels and publishes
  them to PyPI; none has been made yet), a package on PyPI.
- A deprecation policy before 1.0 (from 1.0 on, what is deprecated is said
  one MINOR before it is removed), or a list of what changed between two
  commits other than the commit log; the changelog lists what changes
  between releases.
- A pure-Python implementation, or one that does not need the native
  library.
