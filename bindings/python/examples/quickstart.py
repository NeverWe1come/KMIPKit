"""The first request: connect, have the server make a key, read it back and
destroy it.

This file is a whole program and uses nothing of the other examples, so
that it can be copied as the first file of a new project.

    KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \\
        python quickstart.py
"""

from __future__ import annotations

import os
import sys

from kmipkit import Attributes, Client, KmipError, Options
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, ObjectType, Tag


def run() -> None:
    # Where the server is, from the environment.
    options = Options(host=os.environ.get("KMIP_HOST", "localhost"))
    options.port = int(os.environ.get("KMIP_PORT", "5696"))

    # Whom to trust (the authority that signed the server's certificate)
    # and who we are (a client certificate and its private key).
    options.ca_file = os.environ.get("KMIP_CA")
    if "KMIP_CERT" in os.environ and "KMIP_KEY" in os.environ:
        options.certificate_file = os.environ["KMIP_CERT"]
        options.key_file = os.environ["KMIP_KEY"]

    # Connecting agrees on the newest KMIP version both ends speak. The
    # connection is closed when the `with` block ends.
    with Client(options) as client:
        # A version is one number: the major in the high byte, the minor in the low.
        version = client.version
        print(f"connected, speaking KMIP {version >> 8}.{version & 0xFF}")

        # The server makes a 256-bit AES key and answers with its identifier.
        attributes = (
            Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .add_mask(
                Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
            )
        )
        created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
        key = created.unique_identifier
        print(f"created {key}")

        # Get returns the object. The library's copy of the key is erased
        # when the call returns; `key_bytes` is a copy in Python's memory.
        got = client.get(unique_identifier=key)
        material = got.object.key_bytes(version)
        print(f"read it back: {len(material)} bytes of key")

        client.destroy(unique_identifier=key)
        print(f"destroyed {key}")


def main() -> int:
    try:
        run()
    except KmipError as error:
        # An error says what happened; its hint, what may fix it.
        print(f"error: {error.message}", file=sys.stderr)
        if error.hint is not None:
            print(f"hint: {error.hint}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
