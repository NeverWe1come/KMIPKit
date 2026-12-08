"""Sign with a private key that never leaves the server, and verify the
signature.

    python sign.py
"""

from __future__ import annotations

import sys

from _common import retire, run

from kmipkit import Attributes, Client, Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    PaddingMethod,
    Tag,
    ValidityIndicator,
)


def pss() -> Item:
    """RSASSA-PSS with SHA-256. Saying it in every request, instead of
    relying on what the server does by default, gives the same signature
    scheme on every server."""
    return Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
        Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA),
    )


def verify(
    client: Client, public_key: str, parameters: Item, data: bytes, signature: bytes
) -> bool:
    """Whether `signature` is the signature of `data`, as the server says."""
    verified = client.signature_verify(
        unique_identifier=public_key,
        cryptographic_parameters=parameters,
        data=data,
        signature_data=signature,
    )
    return verified.validity_indicator == ValidityIndicator.VALID


def example(client: Client, private_key: str, public_key: str) -> None:
    client.activate(unique_identifier=private_key)
    client.activate(unique_identifier=public_key)
    parameters = pss()
    document = b"pay 100 to Ana"

    signed = client.sign(
        unique_identifier=private_key, cryptographic_parameters=parameters, data=document
    )
    if signed.signature_data is None:
        sys.exit("the server did not return the signature")
    print(f"signature of {len(signed.signature_data)} bytes")

    # Anyone with the public key can verify: here the server does. (The
    # public key can also be fetched with `get` and used locally.)
    valid = verify(client, public_key, parameters, document, signed.signature_data)
    print(f"the document: valid = {str(valid).lower()}")
    valid = verify(client, public_key, parameters, b"pay 900 to Ana", signed.signature_data)
    print(f"another document: valid = {str(valid).lower()}")


def with_key_pair(client: Client) -> None:
    # A key pair is two objects: the private key signs, the public key
    # verifies. Each gets its own usage mask; what both share goes in the
    # common attributes.
    pair = client.create_key_pair(
        common_attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2048),
        private_key_attributes=Attributes().add_mask(
            Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN
        ),
        public_key_attributes=Attributes().add_mask(
            Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY
        ),
    )
    private_key = str(pair.private_key_unique_identifier)
    public_key = str(pair.public_key_unique_identifier)
    try:
        example(client, private_key, public_key)
    finally:
        retire(client, private_key)
        retire(client, public_key)


if __name__ == "__main__":
    sys.exit(run(with_key_pair))
