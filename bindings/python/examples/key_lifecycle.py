"""The life of a key: create it, find it by name, put it in use, rotate it,
retire it and destroy it.

A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
use it yet), becomes Active, and must be revoked (Deactivated or
Compromised) before it can be destroyed. The server enforces the order.

    python key_lifecycle.py
"""

from __future__ import annotations

import contextlib
import sys

from _common import name_of, retire, revocation_reason, run, unique_name

from kmipkit import Attributes, Client, Item, KmipError
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Tag,
)


def print_state(client: Client, key: str) -> None:
    # Ask for the attributes wanted, by tag; without any, the server returns
    # all of them. An *Attribute Reference* is an item: an Enumeration whose
    # value is the tag of the attribute.
    wanted = [Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE)]
    read = client.get_attributes(unique_identifier=key, attribute_references=wanted)
    state = read.attributes.get(Tag.STATE)
    if state is not None:
        print(f"state: {name_of(Tag.STATE, state.get_enumeration() or 0)}")


def example(client: Client) -> None:
    name = unique_name("lifecycle")
    # The two keys of this example; None until the server has made them.
    key: str | None = None
    rotated: str | None = None
    try:
        # 1. Create. The server makes the key; it never has to leave it. The
        #    usage mask says what the key may do, and the server refuses the
        #    rest. The attributes of the key are a list, built one by one:
        #    the tag says which attribute, the method which type its value has.
        attributes = (
            Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .add_name(name)
            .add_mask(
                Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
            )
        )
        created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
        key = str(created.unique_identifier)
        print(f"created {key}")

        # 2. Find it again. A program usually keeps the name, not the
        #    identifier the server chose. Locate takes the attributes the
        #    objects wanted have.
        found = client.locate(attributes=Attributes().add_name(name))
        for identifier in found.unique_identifiers or ():
            print(f"found by name: {identifier}")

        # 3. Activate: from now on the key can be used.
        client.activate(unique_identifier=key)
        print_state(client, key)

        # 4. Rotate: a new key with the same attributes replaces this one.
        #    The server links the two, so the old one can still decrypt old data.
        replaced = client.re_key(unique_identifier=key)
        rotated = str(replaced.unique_identifier)
        print(f"rotated: {key} is replaced by {rotated}")

        # 5. Retire both. Revoking says why; an active key cannot be destroyed.
        for identifier in (key, rotated):
            # The replacement may not have been activated by the server.
            with contextlib.suppress(KmipError):
                client.revoke(
                    unique_identifier=identifier,
                    revocation_reason=revocation_reason("the example is over"),
                )
            client.destroy(unique_identifier=identifier)
            print(f"destroyed {identifier}")
        key = rotated = None
    finally:
        # If something failed on the way, leave nothing behind all the same.
        retire(client, key)
        retire(client, rotated)


if __name__ == "__main__":
    sys.exit(run(example))
