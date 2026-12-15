"""Keys by name, their rotation and the inventory, with the client of the
core's package: what is asked, what fails, and that no failure after the
*Re-key* loses the new key."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from kmipkit import Client, Item, KmipError, Refuse, Request, Send, Verdict
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Operation, State, Tag

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    Guard,
    MadeUnder,
    Policy,
    Rotated,
    RotationProblemKind,
    Rules,
)
from kmipkit_agility.rotation import inventory_of, rotated_of

from .conftest import Server
from .test_agility import options

POLICY = """\
format: 1
name: orders
serial: 1
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  short:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
"""


class Between:
    """A client that calls `before(request)` before each request, and may
    change the payload of the answer: what the guard uses of a `Client`."""

    def __init__(
        self,
        client: Client,
        before: Callable[[Request[Any]], None] = lambda request: None,
        after: Callable[[Item], Item] = lambda payload: payload,
    ) -> None:
        self._client, self._before, self._after = client, before, after
        self.version = client.version
        self.sent: list[int] = []

    def send_raw(self, request: Request[Any]) -> Item:
        self._before(request)
        self.sent.append(request.OPERATION)
        return self._after(self._client.send_raw(request))


def make(guard: Guard, client: Client, recipe: str, name: str) -> str:
    """An Active key, or pair, of `recipe`: its identifier."""
    made = guard.create_key(client, recipe, name)
    client.activate(made.unique_identifier)
    if made.public_key is not None:
        client.activate(made.public_key)
    return made.unique_identifier


@contextmanager
def connected(server: Server, port: int = 0) -> Iterator[tuple[Guard, Client]]:
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy) as guard,
        Client(options(server, port=port or server.port, request_hook=guard.hook)) as client,
    ):
        yield guard, client


def test_a_key_is_rotated_and_found_by_its_name(server: Server) -> None:
    with connected(server) as (guard, client):
        old = make(guard, client, "dek", "python-orders")
        assert guard.key(client, "python-orders") == old
        assert guard.rotate_if_due(client, "dek", "python-orders") is None

        rotated = guard.rotate(client, "dek", "python-orders")
        new = rotated.created.unique_identifier
        assert new != old and rotated.replaced.unique_identifier == old
        assert (rotated.state, rotated.replaced_state) == (State.ACTIVE, State.ACTIVE)
        assert (rotated.public_state, rotated.created.public_key) == (None, None)
        assert rotated.problems == []
        assert guard.key(client, "python-orders") == new

        # Old enough, it is due.
        client.set_attribute(new, Item.date_time(Tag.INITIAL_DATE, int(time.time()) - 100 * 86400))
        due = guard.rotate_if_due(client, "dek", "python-orders")
        assert due is not None and due.replaced.unique_identifier == new

        # With an Offset the name leads to no Active key until it passes.
        later = guard.rotate(client, "dek", "python-orders", offset=3600)
        assert later.state == State.PRE_ACTIVE and later.problems == []
        with pytest.raises(AgilityError) as waits:
            guard.key(client, "python-orders")
        assert waits.value.status == agility.NOT_FOUND
        assert later.created.unique_identifier in str(waits.value)
        for wrong in (-1, 1 << 32):
            with pytest.raises(ValueError):
                guard.rotate(client, "dek", "python-orders", offset=wrong)


def test_a_pair_is_rotated_whole_and_marked_again(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        make(guard, client, "signing", "python-signer")
        # Another version in force: the mark of both new keys is modified.
        with Policy.from_yaml(POLICY.replace("serial: 1", "serial: 2")) as policy:
            guard.set_policy(policy)
        watched: Any = Between(client)
        rotated = guard.rotate(watched, "signing", "python-signer")
        assert rotated.problems == []
        assert watched.sent.count(Operation.RE_KEY_KEY_PAIR) == 1
        assert watched.sent.count(Operation.MODIFY_ATTRIBUTE) == 2
        assert (rotated.state, rotated.public_state) == (State.ACTIVE, State.ACTIVE)
        assert (rotated.replaced_state, rotated.replaced_public_state) == (2, 2)
        public = rotated.created.public_key
        assert public is not None and public != rotated.replaced.public_key
        assert guard.key(client, "python-signer-public") == public
        marks = {key.unique_identifier: key for key in guard.inventory(client).keys}
        assert marks[public].made_under is MadeUnder.IN_FORCE
        assert marks[rotated.replaced.unique_identifier].made_under is MadeUnder.OTHER


def test_each_kind_of_error(server: Server) -> None:
    def status(task: Callable[[], object]) -> int:
        with pytest.raises(AgilityError) as failed:
            task()
        assert str(failed.value)
        return failed.value.status

    with connected(server) as (guard, client):
        assert status(lambda: guard.key(client, "python-nobody")) == agility.NOT_FOUND
        for _ in range(2):
            make(guard, client, "dek", "python-twice")
        assert status(lambda: guard.key(client, "python-twice")) == agility.SEVERAL
        key = make(guard, client, "short", "python-errors")

        def rotate(recipe: str, through: Any = client) -> int:
            return status(lambda: guard.rotate(through, recipe, "python-errors"))

        assert rotate("dek") == agility.NOT_AS_RECIPE
        assert rotate("nothing") == agility.REFUSED
        hides: Any = Between(client, after=without_length)
        assert rotate("short", hides) == agility.NOT_KNOWN
        client.set_attribute(key, Item.date_time(Tag.PROTECT_STOP_DATE, int(time.time()) - 60))
        assert rotate("short") == agility.EXPIRED
        assert Operation.RE_KEY not in hides.sent


def without_length(payload: Item) -> Item:
    """The payload without any *Cryptographic Length*."""
    if not payload.child(Tag.ATTRIBUTES):
        return payload
    fields = [
        Item.structure(Tag.ATTRIBUTES, *(a for a in field if a.tag != Tag.CRYPTOGRAPHIC_LENGTH))
        if field.tag == Tag.ATTRIBUTES
        else field
        for field in payload
    ]
    return Item.structure(payload.tag, *fields)


class Stopped(Exception):
    """Of the program, not of the library."""


def test_no_failure_after_the_re_key_loses_the_new_key(server: Server) -> None:
    with connected(server) as (guard, client):

        def from_request(number: int, name: str) -> tuple[Any, Any]:
            make(guard, client, "dek", name)
            count = iter(range(1000))

            def stop(request: Request[Any]) -> None:
                del request
                if next(count) >= number:
                    raise Stopped("the program stopped")

            through: Any = Between(client, stop)
            try:
                return guard.rotate(through, "dek", name), through.sent
            except Stopped as raised:  # the program's own exception, not a copy
                return raised, through.sent

        before = after = 0
        for number in range(100):
            result, sent = from_request(number, f"python-stopped-{number}")
            if Operation.RE_KEY not in sent:
                before += 1
                assert isinstance(result, Stopped)
                continue
            assert result.created.unique_identifier
            if not result.problems:
                break
            after += 1
            assert result.problems[0].kind is RotationProblemKind.UNREAD
            assert "the program stopped" in result.problems[0].message
        assert before >= 2 and after >= 2


def test_what_the_program_closes_or_stops_under_way(server: Server) -> None:
    def rotate(name: str, act: Callable[[Guard, Client], None]) -> Rotated:
        """A rotation during which `act` runs, right after the Re-key."""
        with connected(server) as (guard, client):
            make(guard, client, "dek", name)

            def after(payload: Item) -> Item:
                if through.sent[-1] == Operation.RE_KEY:
                    act(guard, client)
                return payload

            through: Any = Between(client, after=after)
            return guard.rotate(through, "dek", name)

    # The guard closed: what is under way has its own.
    assert rotate("python-guard", lambda guard, client: guard.close()).created.unique_identifier
    # The client closed.
    closed = rotate("python-client", lambda guard, client: client.close())
    assert closed.state is None and "closed" in closed.problems[0].message

    # The hook refuses from then on.
    def no_more(message: Item) -> Verdict:
        del message
        return Refuse("no more")

    refused = rotate("python-hook", lambda guard, client: client.set_request_hook(no_more))
    assert "no more" in refused.problems[0].message

    # The order to stop the program: raised, with the new key, and nothing
    # more is sent.
    sent: list[int] = []

    def interrupt(guard: Guard, client: Client) -> None:
        def count(message: Item) -> Verdict:
            del message
            sent.append(1)
            return Send()

        client.set_request_hook(count)
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt) as interrupted:
        rotate("python-interrupt", interrupt)
    assert sent == []
    # The answer to the Re-key was lost with it: nothing is known of it.
    assert not hasattr(interrupted.value, "rotated")


def test_an_interruption_after_the_re_key_carries_the_new_key(server: Server) -> None:
    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-interrupted")

        def interrupt(request: Request[Any]) -> None:
            del request
            # Once: a second request would be sent.
            if Operation.RE_KEY in through.sent and not asked:
                asked.append(True)
                raise KeyboardInterrupt

        asked: list[bool] = []

        through: Any = Between(client, interrupt)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            guard.rotate(through, "dek", "python-interrupted")
        rotated: Rotated = interrupted.value.rotated  # type: ignore[attr-defined]
        assert through.sent[-1] == Operation.RE_KEY, "nothing is sent after it"
        assert rotated.created.unique_identifier == guard.key(client, "python-interrupted")
        assert "KeyboardInterrupt" in rotated.problems[0].message


def test_the_inventory(server: Server) -> None:
    with connected(server) as (guard, client):
        mine = make(guard, client, "dek", "python-inventory")
        whole = guard.inventory(client)
        assert whole.complete
        (key,) = [key for key in whole.keys if key.unique_identifier == mine]
        assert key.object_type is ObjectType.SYMMETRIC_KEY and key.state is State.ACTIVE
        assert key.algorithm is CryptographicAlgorithm.AES and key.length == 256
        assert key.names == ["python-inventory"]
        assert (key.recipe, key.due, key.error) == ("dek", False, None)
        assert key.made_under is MadeUnder.IN_FORCE and key.today.rules is Rules.ALLOWED
        assert [(one.name, one.serial) for one in key.policies] == [("orders", 1)]
        paged: Any = Between(client)
        assert guard.inventory(paged, page_size=1) == whole
        assert paged.sent.count(Operation.LOCATE) > len(whole.keys)

        with Policy.from_yaml(
            "format: 1\nname: orders\nrules:\n  - rule: no-aes\n    operations: [Create]\n"
            "    field: Cryptographic Algorithm\n    deny: AES\n"
        ) as stricter:
            guard.set_policy(stricter)
        (key,) = [key for key in guard.inventory(client).keys if key.unique_identifier == mine]
        assert key.made_under is MadeUnder.OTHER
        today = key.today
        assert (today.rules, today.policy, today.rule) == (Rules.REFUSED, "orders", "no-aes")
        assert today.why

        # Without a list there is no inventory: the client's own error.
        client.set_request_hook(lambda message: Refuse("no more"))
        with pytest.raises(KmipError, match="no more"):
            guard.inventory(client)


def test_a_newer_library_is_read() -> None:
    """Words and numbers this package does not know, and a key added."""
    half = {"unique_identifier": "a", "public_key": None, "state": 99, "public_state": None}
    rotated = rotated_of(
        {"created": half, "replaced": half, "problems": [{"kind": "new", "message": "m"}], "x": 1}
    )
    assert rotated.state == 99
    assert rotated.problems[0].kind is RotationProblemKind.OTHER
    key = {
        "unique_identifier": "a",
        "object_type": 77,
        "names": [],
        "state": None,
        "algorithm": 0x80000001,
        "length": None,
        "made_under": "new",
        "policies": [{"name": "n", "version": "v", "serial": 2**64 - 1}],
        "recipe": None,
        "today": {"rules": "new"},
        "due": None,
        "error": "why",
    }
    (read,) = inventory_of({"complete": False, "keys": [key]}).keys
    assert (read.object_type, read.algorithm, read.state) == (77, 0x80000001, None)
    assert read.made_under is MadeUnder.UNKNOWN and read.today.rules is Rules.UNKNOWN
    assert read.policies[0].serial == 2**64 - 1


def test_a_request_this_package_does_not_know() -> None:
    from ctypes import addressof, create_string_buffer

    from kmipkit_agility import _ffi
    from kmipkit_agility.rotation import _request

    items = Item.structure(Tag.ATTRIBUTES).encode()
    buffer = create_string_buffer(items, len(items))
    step = _ffi.Step(operation=0x7F, items=addressof(buffer), items_len=len(items))
    with pytest.raises(AgilityError) as unknown:
        _request(step)
    assert unknown.value.status == agility.INTERNAL
