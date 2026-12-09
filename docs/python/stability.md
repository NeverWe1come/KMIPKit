# Stability

What can be relied on today, and what can change. The project's releases
and the promises that hold for every language are in
[governance](../evaluating/governance.md#releases-and-versions); the C
interface the package is built on has its own page,
[C stability](../c/stability.md), and everything said there holds here.

## Where it stands

| | Today |
|---|---|
| Version | `0.1.0`: `kmipkit.__version__`, and `version` in `pyproject.toml`. The native library says `0.1.0` too (`kmipkit.library_version()`), at every commit so far. |
| Releases | None. Nothing on PyPI, no wheel to download: the package is installed from a clone, with the library built from the same clone ([install](install.md)). |
| Classifier | `Development Status :: 3 - Alpha`. |
| Changelog | None. The history is the commit log. |
| Compatibility promise | None before a first release: names, signatures and behaviour can change from one commit to the next. |
| Maintainers | One. |

## The package and the library come from the same commit

The package describes every function and structure of the native library
to `ctypes` from a table generated from the C headers
([internals](internals.md#how-it-is-made)). When it loads a library, it
checks that every function it declares is there and that its version is
the package's, and refuses a library that lacks one or is of another
version (`load_library(check_version=False)` takes it anyway). Every
commit is `0.1.0` for now, so the version does not tell two commits
apart, and nothing can check the layout of the structures: a library
built from another commit, whose structures gained or lost a field, loads
and then reads or writes memory wrongly. Until there is a release with a
compatibility promise, **install the package and build the library from
the same checkout**, and rebuild both together.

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

- A release, a package on PyPI or a wheel with the library inside (the
  `pyproject.toml` is ready for it: [install](install.md#wheels)).
- A deprecation policy, or a list of what changed between two commits
  other than the commit log.
- A pure-Python implementation, or one that does not need the native
  library.
