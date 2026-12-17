"""Envelope encryption: seal data here with a key of its own, used once,
that a key of the KMS protects.

The KMS sees 32 bytes per message, never the data, and its key never leaves
it. The context ("table=users;column=iban") is not stored: data opens only
with the context it was sealed with. docs/envelope.md says when to use this,
and how.

    python envelope.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, retire, run, unique_name

from kmipkit import Client, Envelope, Integrity
from kmipkit.constants import CryptographicUsageMask


def example(client: Client, key: str) -> None:
    iban = b"ES91 2100 0418 4502 0005 1332"
    context = b"table=users;column=iban"
    with Envelope(key) as envelope:
        # One Encrypt of the KMS: it encrypts the data key, not the data.
        sealed = envelope.seal(client, iban, context)
        # What the sealed data says of itself, without the KMS.
        info = Envelope.info(sealed)
        named = "created here" if info.key == key else info.key
        print(f"{len(iban)} bytes sealed to {len(sealed)}, under the KMS key {named}")

        # One Decrypt of the KMS. The bytearray is the program's to erase.
        opened = envelope.open(client, sealed, context)
        print(f"opened: {opened.decode()}")
        opened[:] = bytes(len(opened))

        # With another context it does not open.
        try:
            envelope.open(client, sealed, b"table=users;column=name")
        except Integrity as moved:
            print(f"with another context: {moved.kind.name}")
        else:
            sys.exit("sealed data opened with another context")


def with_key(client: Client) -> None:
    key = create_aes_key(
        client,
        unique_name("envelope"),
        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    try:
        client.activate(key)
        example(client, key)
    finally:
        retire(client, key)


if __name__ == "__main__":
    sys.exit(run(with_key))
