"""Take a key out of the server safely: wrapped (encrypted) with another
key, so that it never travels or rests in the clear.

The usual reason is moving a key to another system that holds the same
wrapping key, or keeping a backup that is useless without the server.

    python wrap_export.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, name_of, retire, run, unique_name

from kmipkit import Client, Item
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    EncodingOption,
    ItemType,
    Tag,
    WrappingMethod,
)


def specification(client: Client, wrapping_key: str) -> Item:
    """How to wrap: encrypt the key bytes with the wrapping key, using AES
    Key Wrap (RFC 3394), the algorithm made for this. *Key Wrapping
    Specification* is a structure built as an item, with two more inside."""
    parameters = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.NISTKEYWRAP),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
    )
    # Inside an item, an identifier has the type the version of KMIP of the
    # connection gives it; this constructor chooses it.
    identifier = Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, wrapping_key, client.version)
    return Item.structure(
        Tag.KEY_WRAPPING_SPECIFICATION,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
        Item.structure(Tag.ENCRYPTION_KEY_INFORMATION, identifier, parameters),
        # Wrap the key bytes alone, not a TTLV structure around them: what
        # any other implementation of RFC 3394 unwraps.
        Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
    )


def example(client: Client, wrapping_key: str, data_key: str) -> None:
    client.activate(unique_identifier=wrapping_key)
    client.activate(unique_identifier=data_key)

    wrapped = client.get(
        unique_identifier=data_key,
        key_wrapping_specification=specification(client, wrapping_key),
    )
    # The object is an item: a Symmetric Key, with a Key Block inside. The
    # *Key Value* of a wrapped key is a Byte String; of one in the clear, a
    # structure with the Key Material in it.
    block = wrapped.object.child(Tag.KEY_BLOCK)
    value = block.child(Tag.KEY_VALUE) if block is not None else None
    if block is None or value is None or value.type != ItemType.BYTE_STRING:
        sys.exit("the server returned the key unwrapped")
    # 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
    print(f"the key, wrapped: {len(value.get_bytes() or b'')} bytes")

    # The key block says how it was wrapped, for whoever unwraps it.
    how = block.child(Tag.KEY_WRAPPING_DATA)
    method = how.child(Tag.WRAPPING_METHOD) if how is not None else None
    if method is None:
        sys.exit("the wrapped key does not say how it was wrapped")
    print(f"wrapping method: {name_of(Tag.WRAPPING_METHOD, method.get_enumeration() or 0)}")

    # For comparison, the same key in the clear. A server lets a key out
    # like this only if it is extractable and not sensitive; many keys
    # should be neither.
    plain = client.get(unique_identifier=data_key)
    # The bytes of the key, whatever the format the server sent it in.
    key = plain.object.key_bytes(client.version)
    print(f"the key, in the clear: {len(key)} bytes")


def with_keys(client: Client) -> None:
    wrapping_key: str | None = None
    data_key: str | None = None
    try:
        # The wrapping key: it may wrap and unwrap other keys, nothing else.
        wrapping_key = create_aes_key(
            client,
            unique_name("wrapping"),
            CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY,
        )
        # The key to take out.
        data_key = create_aes_key(
            client,
            unique_name("data"),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
        )
        example(client, wrapping_key, data_key)
    finally:
        retire(client, data_key)
        retire(client, wrapping_key)


if __name__ == "__main__":
    sys.exit(run(with_keys))
