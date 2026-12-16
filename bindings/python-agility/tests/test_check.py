"""What a KMS can do of a policy: asked by the program, by a central server
and through its state folder."""

from __future__ import annotations

import time
from datetime import timedelta
from pathlib import Path

import pytest
from kmipkit import Client, Item, Refuse, Refused, Send
from kmipkit.constants import Version

import kmipkit_agility as agility
from kmipkit_agility import AgilityError, Capability, CheckState, KmsReport, Policy, RecipeCheck
from kmipkit_agility.checks import answers_of, wait_ms

from .conftest import Server
from .test_agility import central_and_store, connection, options

ASKED = """\
format: 1
name: asked
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
"""

LONG = timedelta(seconds=10)


def check_report(report: KmsReport | None) -> None:
    """The fake server does not say what it is: AES is not known, and KMIP
    2.1 does not have ML-DSA-65."""
    assert report is not None
    assert report.version == Version.V2_1 and report.measured is None
    found = [(recipe.recipe, recipe.can) for recipe in report.recipes]
    assert found == [("dek", Capability.UNKNOWN), ("signing", Capability.NO)]
    assert all(recipe.why for recipe in report.recipes)


def test_whether_a_kms_can_make_the_keys(tmp_path: Path, server: Server) -> None:
    kms, gone = connection(server, server.port), connection(server, 1)  # nothing listens there
    with Policy.from_yaml(ASKED) as policy, Client(options(server)) as client:
        check_report(policy.check(client))
        # The request passes the hook of the client, and its error is the client's.
        client.set_request_hook(lambda message: Refuse("not now"))
        with pytest.raises(Refused, match="not now"):
            policy.check(client)

    # A policy closed meanwhile is checked to the end; a closed one sends nothing.
    closed = Policy.from_yaml(ASKED)
    sent: list[Item] = []

    def closes(message: Item) -> Send:
        sent.append(message)
        closed.close()
        return Send()

    with Client(options(server)) as client:
        client.set_request_hook(closes)
        check_report(closed.check(client))
        with pytest.raises(ValueError, match="closed"):
            closed.check(client)
        assert len(sent) == 1

    with central_and_store(tmp_path, server) as (central, store), store.guard():
        # The program listens a moment after its first guard is made.
        for _ in range(100):
            (answer,) = central.check(ASKED, "client", LONG)
            if answer.outcome.state is not CheckState.NOT_CONNECTED:
                break
            time.sleep(0.1)
        assert answer.outcome.state is CheckState.NO_CONNECTIONS and not answer.has_trouble

        store.check_with("main", kms)
        store.check_with("gone", gone)
        state = tmp_path / ".state"
        for answers in (
            central.check(ASKED, "cli*", LONG),
            agility.check_with_server(state, ASKED, "*", LONG),
        ):
            (answer,) = answers
            assert answer.cn == "client" and answer.connection and answer.has_trouble
            assert answer.outcome.state is CheckState.CHECKED
            main, missing = answer.outcome.connections
            assert (main.name, main.error) == ("main", None)
            check_report(main.report)
            assert missing.name == "gone" and missing.report is None
            assert missing.error == "could not connect, or the connection was lost"
        assert central.check(ASKED, "nobody", timedelta(0)) == []

        with pytest.raises(AgilityError) as invalid:
            central.check("format: 2\n", "*", LONG)
        assert (invalid.value.status, invalid.value.line) == (agility.INVALID_POLICY, 1)
        with pytest.raises(AgilityError) as failed:
            agility.check_with_server(state, "format: 2\n", "*", timedelta(seconds=2))
        assert failed.value.status == agility.FAILED
        # What cannot cross is refused before C is called.
        with pytest.raises(ValueError, match="negative"):
            central.check(ASKED, "*", timedelta(seconds=-1))
        with pytest.raises(ValueError, match="negative"):
            agility.check_with_server(state, ASKED, "*", timedelta(microseconds=-1))
        with pytest.raises(ValueError, match="zero byte"):
            central.check(ASKED, "*\0", LONG)
        with pytest.raises(ValueError, match="zero byte"):
            store.check_with("main\0", kms)


def test_what_a_newer_library_answers_is_not_lost() -> None:
    silent = dict.fromkeys(("vendor", "server", "product", "server_version", "measured"))
    recipes = [{"recipe": "dek", "can": "maybe", "why": "who knows"}]
    asleep, checked = answers_of(
        [
            {"cn": "a", "connection": None, "trouble": True, "outcome": {"state": "asleep"}},
            {
                "cn": "b",
                "connection": 7,
                "trouble": False,
                "outcome": {
                    "state": "checked",
                    "connections": [{"name": "main", "kmip": "4.1", "recipes": recipes, **silent}],
                },
            },
        ]
    )
    assert asleep.outcome.state is CheckState.OTHER and asleep.has_trouble
    report = checked.outcome.connections[0].report
    assert report is not None and str(report.version) == "4.1"
    assert report.recipes == [RecipeCheck("dek", Capability.UNKNOWN, "who knows")]
    assert [wait_ms(timedelta(microseconds=us)) for us in (0, 1, 2500)] == [0, 1, 2]
