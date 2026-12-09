"""Find out why something does not work: see the messages, check a request
before sending it, and read what an error suggests.

    python diagnostics.py
"""

from __future__ import annotations

import sys

from _common import name_of, options, report, retire, unique_name

from kmipkit import Attributes, Client, Event, Id, KmipError, ServerError, operations
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Tag,
)


def trace(event: Event) -> None:
    """1. A trace: every message, as it is exchanged. The text has no
    secrets in it (keys, data and passwords are shown as their size), so it
    can go to a log. The function is called by the thread that uses the
    client."""
    print(event.text + "\n", file=sys.stderr)


def example(client: Client) -> None:
    # The request form: the request as an object, every field by its name in
    # the specification, the attributes one by one. It is what the methods
    # and their shortcuts (`client.create_aes_key(256, name=...)` builds this
    # same request) build and send; a program writes it itself to keep a
    # request, check or preview it before sending it, put it in a batch
    # later, or give a field no shortcut has (docs/python/requests.md).
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_name(unique_name("diagnostics"))
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
    )
    create = operations.CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)

    # 2. A request can be seen and checked before it is sent. The preview is
    #    the message as it would travel; validating says whether it can be
    #    written in the KMIP version of the connection.
    print(f"--- what would be sent ---\n{client.preview_request(create)}")
    client.validate_request(create)
    key = str(client.send(create).unique_identifier)
    try:
        # Something this version of KMIP does not have is found without the
        # server: before KMIP 3.0 an object cannot be fetched by its name.
        by_name = operations.GetRequest(unique_identifier=Id.name("backups"))
        try:
            client.validate_request(by_name)
        except KmipError as refusal:
            print(f"--- not valid in KMIP {client.version} ---\n{refusal.message}\n")

        # 3. An error says what happened; its hint, when there is one, what
        #    to try. The trace has printed both already.
        try:
            client.get("there is no such object")
        except KmipError as refusal:
            print(f"--- an error ---\n{refusal.message}")
            if refusal.hint is not None:
                print(f"hint: {refusal.hint}")
            # Errors are data, too: a program can tell them apart.
            print(f"kind: {refusal.kind.name}")
            if isinstance(refusal, ServerError):
                print(f"result reason: {name_of(Tag.RESULT_REASON, refusal.result_reason)}")
            print(f"connection failure: {str(refusal.is_connection_failure).lower()}")

        # 4. A response keeps the message it was read from, exactly as it
        #    arrived, for when even the trace is not enough.
        got = client.get(key)
        print(f"\n--- the raw response: {len(got.raw_ttlv or b'')} bytes of TTLV ---")
    finally:
        retire(client, key)


def main() -> int:
    settings = options()
    settings.trace = trace
    try:
        with Client(settings) as client:
            example(client)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
