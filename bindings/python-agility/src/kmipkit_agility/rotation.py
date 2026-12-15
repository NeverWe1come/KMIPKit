"""Keys by name, their rotation and the inventory (docs/agility.md): the
library says each request and what the answers mean, and the program's client
sends it (decision 0039)."""

from __future__ import annotations

import json
import signal
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref, c_uint32, c_void_p, pointer, sizeof, string_at
from dataclasses import dataclass
from enum import Enum
from typing import Any

from kmipkit import Attributes, Client, Item, KmipError, Request
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Operation, State
from kmipkit.operations import (
    ActivateRequest,
    AddAttributeRequest,
    GetAttributesRequest,
    LocateRequest,
    ModifyAttributeRequest,
    ReKeyKeyPairRequest,
    ReKeyRequest,
)

from . import _ffi
from ._ffi import lib
from ._owned import c_text, known, made
from .errors import INTERNAL, SENDING, AgilityError, check


@dataclass(frozen=True)
class Created:
    """The key `Guard.create_key` or `Guard.rotate` made: its *Unique
    Identifier* (of a pair, the private key's), and of a pair, the public
    key's."""

    unique_identifier: str
    public_key: str | None = None


class RotationProblemKind(Enum):
    """What a `RotationProblem` is, and so what the program does
    (docs/agility.md, "Rotating a key")."""

    #: A new key does not have the name: another program rotated the key
    #: first, or the server does not move names.
    NAME_NOT_MOVED = "name not moved"
    #: A new key is not *Active*, and does not wait for an *Offset*.
    NOT_ACTIVE = "not active"
    #: A date of a new key ends its use, or will before its next rotation.
    DATES = "dates"
    #: With an *Offset*, a replaced key was not left *Active*: no key
    #: protects data until it passes.
    REPLACED_NOT_ACTIVE = "replaced not active"
    #: A new key does not have the mark of the policies in force.
    NOT_MARKED = "not marked"
    #: Something could not be read, so it is not known to be right.
    UNREAD = "unread"
    #: A kind of a newer library that this package does not know.
    OTHER = "other"

    @classmethod
    def _missing_(cls, value: object) -> RotationProblemKind:
        del value
        return cls.OTHER


@dataclass(frozen=True)
class RotationProblem:
    """Something that is not as it should be although the new key was made:
    its `kind`, and the `message`, with the identifier of the key."""

    kind: RotationProblemKind
    message: str


@dataclass(frozen=True)
class Rotated:
    """What `Guard.rotate` did: the key `created` and the one it `replaced`,
    the state of each, and of their public keys in a pair, read afterwards
    (None if it could not be read; a number for a state KMIP does not have),
    and the `problems`, empty if all is as it should be."""

    created: Created
    state: State | int | None
    public_state: State | int | None
    replaced: Created
    replaced_state: State | int | None
    replaced_public_state: State | int | None
    problems: list[RotationProblem]


class MadeUnder(Enum):
    """Which policies a key was made under, as its mark says."""

    #: Those in force.
    IN_FORCE = "in force"
    #: Another version, or another set of policies.
    OTHER = "other"
    #: It has no mark.
    UNMARKED = "unmarked"
    #: Its mark cannot be read; or an answer of a newer library that this
    #: package does not know.
    UNKNOWN = "unknown"

    @classmethod
    def _missing_(cls, value: object) -> MadeUnder:
        del value
        return cls.UNKNOWN


class Rules(Enum):
    """What the rules in force say of a key."""

    #: It could be made today.
    ALLOWED = "allowed"
    #: A rule refuses it.
    REFUSED = "refused"
    #: Something is not known; or an answer of a newer library that this
    #: package does not know.
    UNKNOWN = "unknown"

    @classmethod
    def _missing_(cls, value: object) -> Rules:
        del value
        return cls.UNKNOWN


@dataclass(frozen=True)
class RulesToday:
    """Whether the rules would allow a key to be made today: refused, by
    which `rule` of which `policy`, and `why`; unknown, `why`."""

    rules: Rules
    policy: str | None = None
    rule: str | None = None
    why: str | None = None


@dataclass(frozen=True)
class MarkedPolicy:
    """A policy that the mark of a key names."""

    name: str
    version: str
    serial: int


@dataclass(frozen=True)
class InventoryKey:
    """A key of the inventory. What the server does not say is None, and a
    value of an enumeration KMIP does not have, its number. `policies` and
    `recipe` are those of its mark; `due` says whether its recipe's
    `rotate_every` has passed (None: not known); `error`, why the key could
    not be read. The texts come from the server: escape them before a
    terminal sees them."""

    unique_identifier: str
    object_type: ObjectType | int
    names: list[str]
    state: State | int | None
    algorithm: CryptographicAlgorithm | int | None
    length: int | None
    made_under: MadeUnder
    policies: list[MarkedPolicy]
    recipe: str | None
    today: RulesToday
    due: bool | None
    error: str | None


@dataclass(frozen=True)
class Inventory:
    """The `keys` a client sees; not `complete` if the server did not give
    every key it says it has."""

    keys: list[InventoryKey]
    complete: bool


KEY, ROTATE, ROTATE_IF_DUE, INVENTORY = 1, 2, 3, 4


def run(
    guard: int,
    client: Client,
    kind: int,
    *,
    recipe: str | None = None,
    name: str | None = None,
    offset: int | None = None,
    page_size: int = 0,
) -> tuple[str | None, Any]:
    """Does a task of the library with `client`: the identifier it gave, and
    its JSON. An order to stop is raised once the request under way has its
    answer, with the rotation, if it was done, in its attribute `rotated`."""
    for number in (offset or 0, page_size):
        if not 0 <= number < 1 << 32:
            raise ValueError(f"not a number from 0 to 2^32 - 1: {number}")
    task = _ffi.Task(
        size=sizeof(_ffi.Task),
        kind=kind,
        page_size=page_size,
        recipe=c_text(recipe),
        name=c_text(name),
        offset=None if offset is None else pointer(c_uint32(offset)),
    )
    key, answer, ended = None, None, None
    with _stops_held() as stops:
        try:
            key, answer = _run(guard, client, task, stops)
        except Exception as why:  # noqa: BLE001 - raised below, or the cause of a stop
            ended = why
    if stops:
        stop = stops[0]
        if answer is not None and kind in (ROTATE, ROTATE_IF_DUE):
            stop.rotated = rotated_of(answer)  # type: ignore[attr-defined]
        if ended is not stop:
            stop.__cause__ = ended
        raise stop
    if ended is not None:
        raise ended
    return key, answer


@contextmanager
def _stops_held() -> Iterator[list[BaseException]]:
    """The handlers of the signals run as ever, but what they raise, as Ctrl+C
    does, is left in the list: raised where Python raises it, after any line,
    it would lose the answer of a *Re-key*. In a thread where Python raises
    none of them, it does nothing."""
    stops: list[BaseException] = []

    def holding(handler: Callable[..., Any]) -> Callable[..., Any]:
        def held(*signaled: Any) -> None:
            try:
                handler(*signaled)
            except BaseException as why:  # noqa: BLE001 - raised by `run`
                stops.append(why)

        return held

    before: dict[int, tuple[Any, Any]] = {}
    try:
        for number in sorted(signal.valid_signals()):
            handler = signal.getsignal(number)
            if callable(handler):
                before[number] = (holding(handler), handler)
                try:
                    signal.signal(number, before[number][0])
                except ValueError:  # Not the main thread.
                    break
        yield stops
    finally:
        # SIGINT, the lowest there is as a rule, is held until the last.
        for held_number, (held, handler) in reversed(before.items()):
            if signal.getsignal(held_number) is held:
                signal.signal(held_number, handler)


def _run(
    guard: int, client: Client, task: _ffi.Task, stops: list[BaseException]
) -> tuple[str | None, Any]:
    """The task, a request at a time. Every failure of one is told to the
    library, which knows whether a new key was made: only then does it not
    end the task. Nothing is sent once there is something in `stops`."""
    version = int(client.version)
    steps = c_void_p(made(lib().kmip_agility_guard_start, guard, byref(task), version))
    payload: bytes | None = None
    failure: BaseException | None = None
    try:
        while True:
            step = _next(steps, payload, failure)
            try:
                if step.operation == 0:
                    text = _text(step.json)
                    return _text(step.unique_identifier), None if text is None else json.loads(text)
                if not stops:
                    payload, failure = _send(client, step)
                    if failure is not None and not isinstance(failure, Exception):
                        stops.append(failure)
                elif task.kind in (ROTATE, ROTATE_IF_DUE):
                    payload, failure = None, stops[0]
                else:
                    return None, None
            finally:
                lib().kmip_agility_step_free(byref(step))
    finally:
        lib().kmip_agility_steps_free(steps)


def _send(client: Client, step: _ffi.Step) -> tuple[bytes | None, BaseException | None]:
    """The answer to the request of `step`, or what was raised instead."""
    try:
        return client.send_raw(_request(step)).encode(), None
    except BaseException as why:  # noqa: BLE001 - told to the library, and raised by `run`
        return None, why


def _next(steps: c_void_p, payload: bytes | None, failure: BaseException | None) -> _ffi.Step:
    """The next request, or the end; `failure` itself if the task ends with it."""
    step = _ffi.Step(size=sizeof(_ffi.Step))
    told = None
    if failure is not None:
        told = (str(failure) or type(failure).__name__).replace("\0", "").encode("utf-8", "replace")
    lost = isinstance(failure, KmipError) and failure.is_connection_failure
    try:
        check(
            lambda error: lib().kmip_agility_steps_next(
                steps, payload, len(payload or b""), told, lost, byref(step), error
            )
        )
    except AgilityError as error:
        if error.status == SENDING and failure is not None:
            raise failure from None
        raise
    return step


def _request(step: _ffi.Step) -> Request[Any]:
    """The request of `step`, typed."""
    operation, key = step.operation, _text(step.unique_identifier)
    offset = step.offset if step.has_offset else None
    items = list(Item.decode(string_at(step.items, step.items_len)))
    if operation == Operation.LOCATE:
        return LocateRequest(
            maximum_items=step.maximum_items,
            offset_items=step.offset_items or None,
            attributes=Attributes(*items),
        )
    if operation == Operation.GET_ATTRIBUTES:
        return GetAttributesRequest(unique_identifier=key, attribute_references=items)
    if operation == Operation.ACTIVATE:
        return ActivateRequest(unique_identifier=key)
    if operation == Operation.RE_KEY:
        return ReKeyRequest(unique_identifier=key, offset=offset)
    if operation == Operation.RE_KEY_KEY_PAIR:
        return ReKeyKeyPairRequest(private_key_unique_identifier=key, offset=offset)
    if operation == Operation.ADD_ATTRIBUTE:
        return AddAttributeRequest(unique_identifier=key, new_attribute=items[0])
    if operation == Operation.MODIFY_ATTRIBUTE:
        return ModifyAttributeRequest(
            unique_identifier=key, new_attribute=items[0], current_attribute=items[1]
        )
    raise AgilityError(
        INTERNAL, f"kmipkit-agility: a request this package does not know ({operation})"
    )


def _text(address: int | None) -> str | None:
    """A text of a step, which is not freed: the step is."""
    return string_at(address).decode("utf-8") if address else None


def _state(number: int | None) -> State | int | None:
    return None if number is None else known(State, number)


def _key(value: dict[str, Any]) -> Created:
    return Created(value["unique_identifier"], value["public_key"])


def rotated_of(value: dict[str, Any]) -> Rotated:
    """The rotation the library's JSON says."""
    created, replaced = value["created"], value["replaced"]
    return Rotated(
        _key(created),
        _state(created["state"]),
        _state(created["public_state"]),
        _key(replaced),
        _state(replaced["state"]),
        _state(replaced["public_state"]),
        [
            RotationProblem(RotationProblemKind(problem["kind"]), problem["message"])
            for problem in value["problems"]
        ],
    )


def inventory_of(value: dict[str, Any]) -> Inventory:
    """The inventory the library's JSON says."""
    return Inventory([_inventory_key(key) for key in value["keys"]], value["complete"])


def _inventory_key(key: dict[str, Any]) -> InventoryKey:
    today, algorithm = key["today"], key["algorithm"]
    return InventoryKey(
        key["unique_identifier"],
        known(ObjectType, key["object_type"]),
        key["names"],
        _state(key["state"]),
        None if algorithm is None else known(CryptographicAlgorithm, algorithm),
        key["length"],
        MadeUnder(key["made_under"]),
        [MarkedPolicy(one["name"], one["version"], one["serial"]) for one in key["policies"]],
        key["recipe"],
        RulesToday(Rules(today["rules"]), today.get("policy"), today.get("rule"), today.get("why")),
        key["due"],
        key["error"],
    )
