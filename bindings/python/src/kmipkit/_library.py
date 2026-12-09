"""Finding and loading the C library, `kmipkit_c`.

Where it is looked for, in this order:

1. the path given to `load_library` before anything else is used;
2. the path in the environment variable `KMIPKIT_LIBRARY`;
3. a copy inside the package, in `kmipkit/_lib/` (what a wheel built for one
   platform carries);
4. the system's loader: `ctypes.util.find_library("kmipkit_c")`, then the
   bare file name, which the loader looks for where it always does
   (`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `PATH`...).

Once loaded, every function is declared with the types of the header
(`_ffi.FUNCTIONS`), so that ctypes converts the arguments as C expects, and
the version of the library must be the package's (`VERSION`).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import threading
from pathlib import Path
from typing import Any

from . import _ffi

ENVIRONMENT = "KMIPKIT_LIBRARY"

#: The version of the package, which is that of the library it was made
#: with (`kmip_library_version()`): `kmipkit.__version__`.
VERSION = "0.1.0"

_lock = threading.Lock()
_library: ctypes.CDLL | None = None
_asynchronous = False


def _file_names() -> list[str]:
    if sys.platform == "win32":
        return ["kmipkit_c.dll"]
    if sys.platform == "darwin":
        return ["libkmipkit_c.dylib"]
    return ["libkmipkit_c.so", "libkmipkit_c.so.0"]


def _open(path: str) -> ctypes.CDLL:
    if sys.platform == "win32":
        # The DLLs it needs (OpenSSL's) are looked for next to it too.
        directory = os.path.dirname(os.path.abspath(path))
        if os.path.isdir(directory):
            os.add_dll_directory(directory)
    return ctypes.CDLL(path)


def _candidates(explicit: str | os.PathLike[str] | None) -> list[str]:
    if explicit is not None:
        return [os.fspath(explicit)]
    from_environment = os.environ.get(ENVIRONMENT)
    if from_environment:
        return [from_environment]
    found: list[str] = []
    bundled = Path(__file__).parent / "_lib"
    for name in _file_names():
        if (bundled / name).is_file():
            found.append(str(bundled / name))
    system = ctypes.util.find_library("kmipkit_c")
    if system is not None:
        found.append(system)
    found.extend(_file_names())
    return found


def _declare(library: ctypes.CDLL) -> bool:
    """Declares every function; whether the asynchronous ones are there."""
    asynchronous = True
    for name, (returns, parameters) in _ffi.FUNCTIONS.items():
        try:
            function: Any = getattr(library, name)
        except AttributeError:
            if name in _ffi.ASYNCHRONOUS:
                asynchronous = False
                continue
            raise OSError(
                f"{library._name} has no function {name}: it is not the KMIPKit "
                "library this package was generated for"
            ) from None
        function.restype = returns
        function.argtypes = list(parameters)
    return asynchronous


def _version_problem(library: ctypes.CDLL) -> str | None:
    """Why the library is not of the version of the package, or None."""
    found = library.kmip_library_version()
    text = found.decode("utf-8", "replace") if found else "unknown"
    if text == VERSION:
        return None
    return (
        f"it is version {text} of the KMIPKit library, and this package is version "
        f"{VERSION}: use the library built from the same commit as the package, or "
        "kmipkit.load_library(check_version=False) to load it anyway"
    )


def load_library(path: str | os.PathLike[str] | None = None, *, check_version: bool = True) -> None:
    """Loads the C library from `path`, or from where it is looked for.

    Not needed: the library is loaded the first time it is used. A program
    calls this first to say which file to use, or to find out at start that
    it cannot be found. Calling it again after the library is loaded fails,
    unless it names nothing.

    The library must be of the version of the package (`__version__`,
    `library_version()`): another one raises `OSError`, unless
    `check_version` is False.
    """
    if not isinstance(check_version, bool):
        raise TypeError(f"check_version is True or False, not {type(check_version).__name__}")
    global _library, _asynchronous  # noqa: PLW0603 - loaded once, for the process
    with _lock:
        if _library is not None:
            if path is None:
                return
            raise RuntimeError("the KMIPKit library is already loaded")
        problems: list[str] = []
        for candidate in _candidates(path):
            try:
                library = _open(candidate)
            except OSError as error:
                problems.append(f"{candidate}: {error}")
                continue
            asynchronous = _declare(library)
            problem = _version_problem(library) if check_version else None
            if problem is not None:
                raise OSError(f"{library._name}: {problem}")
            _asynchronous = asynchronous
            _library = library
            return
        raise OSError(
            "the KMIPKit C library (kmipkit_c) cannot be loaded; build it with "
            f"`cargo build -p kmipkit-ffi` and name it in {ENVIRONMENT}, or give "
            "its path to kmipkit.load_library(). Tried: " + "; ".join(problems)
        )


def lib() -> Any:
    """The loaded library, loading it the first time."""
    if _library is None:
        load_library()
    return _library


def has_async() -> bool:
    """Whether the library was built with its asynchronous pool."""
    lib()
    return _asynchronous


def library_path() -> str | None:
    """The file the library was loaded from, once it is loaded."""
    return None if _library is None else str(_library._name)
