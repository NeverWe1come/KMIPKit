"""The library's logs, in Python's `logging`.

The C library gives each line to one function, kept here for as long as the
program runs; it gives the line to the logger of its part of the library:
`kmipkit.client` for `kmipkit::client`, and so on, all under `kmipkit`.
"""

from __future__ import annotations

import atexit
import logging
import threading
from ctypes import c_void_p
from typing import Any

from . import _ffi, _library
from .constants import LogLevel
from .errors import check, in_python

#: The logger every logger of the library is under. Without a handler of the
#: program's, its lines go nowhere.
LOGGER = logging.getLogger("kmipkit")
LOGGER.addHandler(logging.NullHandler())

#: The level of `logging` for the most detailed lines, below `DEBUG`.
TRACE = 5

_TO_PYTHON = {
    LogLevel.ERROR: logging.ERROR,
    LogLevel.WARN: logging.WARNING,
    LogLevel.INFO: logging.INFO,
    LogLevel.DEBUG: logging.DEBUG,
    LogLevel.TRACE: TRACE,
}

_NAMES = {
    "off": LogLevel.OFF,
    "error": LogLevel.ERROR,
    "warn": LogLevel.WARN,
    "warning": LogLevel.WARN,
    "info": LogLevel.INFO,
    "debug": LogLevel.DEBUG,
    "trace": LogLevel.TRACE,
}

#: What comes before the hint in the line of a failure.
_HINT = "; hint: "

_lock = threading.Lock()
_at_exit = False
#: The level the logger `kmipkit` had before `enable_logging` changed it.
_level_before: int | None = None


def _line(context: Any, level: int, target: bytes, text: bytes) -> None:
    """Called by the library, from any thread, for each line."""
    del context
    try:
        logger = logging.getLogger(target.decode("utf-8", "replace").replace("::", "."))
        of = _TO_PYTHON.get(LogLevel(level), TRACE)
        if logger.isEnabledFor(of):
            logger.log(of, "%s", _in_python(text.decode("utf-8", "replace")))
    except Exception:  # noqa: BLE001 - nothing may be raised into the library
        return


def _in_python(line: str) -> str:
    """A line with the hint at its end, if it has one, in the names of
    Python; the rest as it is: it may be the server's words."""
    failure, separator, hint = line.rpartition(_HINT)
    return failure + separator + in_python(hint) if separator else line


# Kept for the life of the program: the library holds its address.
_FUNCTION = _ffi.kmip_log_function(_line)


def _number(level: int | str) -> LogLevel:
    if isinstance(level, bool) or not isinstance(level, (int, str)):
        raise TypeError(f"a level is a number of `logging` or a name, not {type(level).__name__}")
    if isinstance(level, str):
        number = _NAMES.get(level.strip().lower())
        if number is None:
            raise ValueError(f"{level!r} is not a level: {', '.join(_NAMES)}")
        return number
    # The most detailed lines `logging` would let through at this level.
    for number, of in reversed(_TO_PYTHON.items()):
        if of >= level:
            return number
    return LogLevel.ERROR if level <= logging.CRITICAL else LogLevel.OFF


def enable_logging(level: int | str = logging.DEBUG) -> None:
    """Turns the library's logs on: each line, from `level` up, goes to the
    logger of its part of the library (`kmipkit.client`,
    `kmipkit.transport`, `kmipkit.pool`, `kmipkit.profiles`,
    `kmipkit.listener`, `kmipkit.ffi`), all under `kmipkit`.

        logging.basicConfig()                 # where the program's logs go
        kmipkit.enable_logging(logging.DEBUG)

    `level` is one of `logging` (`logging.ERROR` to `logging.DEBUG`, and
    `kmipkit.TRACE`, 5, for each message as text) or a name (`"debug"`,
    `"trace"`...). It is also given to the logger `kmipkit`, so that the
    lines pass it whatever the level of the program's other logs. Where they
    go is the program's `logging` configuration: without one, nowhere.

    The logs are off by default. Without changing the program,
    `KMIPKIT_LOG=debug` turns them on to the standard error, and
    `KMIPKIT_LOG_FILE` to a file; what this function sets wins over both. A
    line never carries a secret (keys, passwords, the data of cryptographic
    operations); it does carry host names and the identifiers and names of
    objects. Not to be called from a handler of `logging`.
    """
    number = _number(level)
    if number is LogLevel.OFF:
        disable_logging()
        return
    global _at_exit, _level_before  # noqa: PLW0603 - the logs of the process
    with _lock:
        if not _at_exit:
            # Before the interpreter goes, the library stops calling Python.
            atexit.register(_quiet)
            _at_exit = True
        if _level_before is None:
            _level_before = LOGGER.level
        LOGGER.setLevel(_TO_PYTHON[number])
        if number is LogLevel.TRACE and logging.getLevelName(TRACE) == f"Level {TRACE}":
            logging.addLevelName(TRACE, "TRACE")
        _set(number, _FUNCTION)


def disable_logging() -> None:
    """Turns the library's logs off, whoever turned them on, and gives the
    logger `kmipkit` the level it had. When it returns, no line is being
    given to a logger any more."""
    global _level_before  # noqa: PLW0603 - the logs of the process
    with _lock:
        _set(LogLevel.OFF, _ffi.kmip_log_function(0))
        if _level_before is not None:
            LOGGER.setLevel(_level_before)
            _level_before = None


def logging_level() -> int | None:
    """The level the library's logs are at now, as a number of `logging`
    (`kmipkit.TRACE` for `trace`), or None if they are off, which they are
    unless the program or the environment turned them on."""
    return _TO_PYTHON.get(LogLevel(_library.lib().kmip_log_level()))


def _set(level: LogLevel, function: Any) -> None:
    check(_library.lib().kmip_log_set(int(level), function, None), c_void_p())


def _quiet() -> None:
    library = _library.loaded()
    if library is not None:
        library.kmip_log_set(int(LogLevel.OFF), _ffi.kmip_log_function(0), None)
