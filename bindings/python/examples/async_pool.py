"""Use the server from asyncio, without blocking the event loop while a
request is in flight.

The asynchronous pool takes the same options and the same requests as the
client of the other examples, and its methods are coroutines. The pool has a
thread of its own that sends the requests over its connections; the answers
come back to the event loop.

    python async_pool.py
"""

from __future__ import annotations

import asyncio
import contextlib
import sys
import time

from _common import options, report, revocation_reason, unique_name

from kmipkit import AsyncPool, Attributes, Item, KmipError, Retry
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Tag,
)

TASKS = 8
CONNECTIONS = 3
MESSAGES = 10


async def task(pool: AsyncPool, key: str, parameters: Item, number: int) -> None:
    """A task: MESSAGES messages to encrypt, one after the other."""
    for message in range(MESSAGES):
        await pool.encrypt(
            unique_identifier=key,
            cryptographic_parameters=parameters,
            data=f"message {message} of task {number}".encode(),
        )


async def example() -> None:
    # The options are the ones of the synchronous client: what they say about
    # retries, connections per request, the trace or the encoding means the
    # same. The first connection is opened now, to agree with the server on
    # the version of KMIP; `connect` does it without blocking the loop.
    settings = options()
    settings.retry = Retry(attempts=3, delay_ms=100)
    async with await AsyncPool.connect(settings, CONNECTIONS) as pool:
        parameters = Item.structure(
            Tag.CRYPTOGRAPHIC_PARAMETERS,
            Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        )
        created = await pool.create(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .add_name(unique_name("async"))
            .add_mask(
                Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
            ),
        )
        key = str(created.unique_identifier)
        try:
            await pool.activate(unique_identifier=key)

            # The tasks: all of them are in flight at once, over the
            # connections of the pool, and the event loop is free meanwhile.
            started = time.monotonic()
            await asyncio.gather(*(task(pool, key, parameters, i) for i in range(TASKS)))
            print(
                f"{TASKS * MESSAGES} messages encrypted by {TASKS} tasks over "
                f"{pool.idle} connections in {(time.monotonic() - started) * 1000:.3f} ms"
            )
        finally:
            # Remove the key, whatever happened.
            with contextlib.suppress(KmipError):
                await pool.revoke(unique_identifier=key, revocation_reason=revocation_reason())
            await pool.destroy(unique_identifier=key)
    # Closing the pool waits for everything in flight, then stops its thread.


def main() -> int:
    try:
        asyncio.run(example())
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
