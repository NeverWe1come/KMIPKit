"""Which policies each program is given: the central server's clients.yaml,
by the Common Name of each program's certificate. A policy given to the
program reaches it (Put), and one no longer given is taken away (Notify,
then the program reads its set again).

The variables are those of central.py; the folder of the server is one of
the example's own.

    python policy_targeting.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from queue import Queue

from _common import SAMPLE, central_server, central_source, expect, wait_listening, write

from kmipkit_agility import Change, ChangeKind, Guard, Mode, Store

#: A second policy, besides the sample.
ORDERS = """format: 1
name: orders
rules:
  - rule: no-rc4
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [RC4]
"""


# [assign]
def assign(folder: Path, pay: str, others: str) -> None:
    """The assignments: the programs whose Common Name starts with `pay-` are
    given `pay`; every other program, `others`. The first line that matches
    decides."""
    text = f"""format: 1
clients:
  - cn: pay-*
    policies: [{pay}]
  - cn: "*"
    policies: [{others}]
"""
    write(folder, text, "clients.yaml")


# [/assign]


def given(guard: Guard) -> None:
    print(f"given: {[policy.name for policy in guard.policies()]}")


def told(change: Change) -> None:
    print(f"the store: {change.policy} {ChangeKind(change.kind).name}: {change.message}")


def run(folder: Path) -> int:
    write(folder, SAMPLE.read_text())
    write(folder, ORDERS, "orders.yaml")
    assign(folder, "payments, orders", "payments")
    # [targeting]
    # The program: its certificate is that of KMIP_CERT, whose Common Name
    # does not start with pay-: it is given payments only.
    changes: Queue[Change] = Queue()
    with (
        central_server(folder) as central,
        Store(central_source(central)) as store,
        store.guard(Mode.ENFORCE) as guard,
    ):
        store.on_change(changes.put)
        given(guard)
        wait_listening(central)

        # Every program is given orders too: the server sends it.
        assign(folder, "payments, orders", "payments, orders")
        told(expect(changes, ChangeKind.APPLIED))
        given(guard)

        # And then no longer: the server tells the program, which reads its
        # set again, and stops applying it.
        assign(folder, "payments, orders", "payments")
        told(expect(changes, ChangeKind.WITHDRAWN))
        given(guard)
    # [/targeting]
    return 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="kmipkit-example-targeting") as folder:
        return run(Path(folder))


if __name__ == "__main__":
    sys.exit(main())
