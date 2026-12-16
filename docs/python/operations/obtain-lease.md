# Obtain Lease (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.obtain_lease` |
| Request | `ObtainLeaseRequest` |
| Response | `ObtainLeaseResponse` |

<!-- /generated -->

## Basic example

Asks how long the program may go on using a key it has read.

```python
from datetime import datetime, timezone

lease = client.obtain_lease(unique_identifier=key)
changed = datetime.fromtimestamp(lease.last_change_date, timezone.utc)
print(f"use it for {lease.lease_time} seconds; last changed on {changed:%Y-%m-%d}")
```

## Advanced example

A copy of the key in memory that respects the lease. While the lease lasts,
nothing is sent. When it ends, the program asks for another, and reads the
key again only if it changed in the meantime.

```python
import time

from kmipkit import Client


class LeasedKey:
    def __init__(self, server: Client, identifier: str) -> None:
        self.client = server
        self.identifier = identifier
        self._material: bytes | None = None
        self._changed = 0
        self._expires = 0.0

    def material(self) -> bytes:
        if self._material is not None and time.monotonic() < self._expires:
            return self._material
        asked = time.monotonic()  # before asking: the lease runs from then
        lease = self.client.obtain_lease(unique_identifier=self.identifier)
        if self._material is None or lease.last_change_date != self._changed:
            got = self.client.get(self.identifier)
            self._material = got.object.key_bytes(self.client.version)
            self._changed = lease.last_change_date
        # Zero means that there is no limit.
        self._expires = asked + (lease.lease_time or float("inf"))
        if time.monotonic() >= self._expires:
            raise TimeoutError("the lease ended before the key arrived")
        return self._material


leased = LeasedKey(client, key)
print(len(leased.material()), "bytes")
```

If the server refuses the lease, the error goes out of `material` and the
old copy is not used, which is what a lease is for.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |
| `lease_time` | `int` | *Lease Time*: how long the client may use the object, in seconds. |
| `last_change_date` | `int` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
