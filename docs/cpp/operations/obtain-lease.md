# Obtain Lease (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Ask the server how long a locally cached copy of a key may be used:

```cpp
kmipkit::ObtainLeaseRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.obtain_lease(req);
std::cout << "Lease seconds: " << res.lease_time << '\n';
```

## Advanced example

Combine *Obtain Lease* and *Get* in a single `Batch` to fetch a key together with its lease window:

```cpp
auto batch = client.batch();
auto r_lease = batch.add_obtain_lease(kmipkit::ObtainLeaseRequest{.unique_identifier = kmipkit::Id::of(key)});
auto r_get = batch.add_get(kmipkit::GetRequest{.unique_identifier = kmipkit::Id::of(key)});
auto results = batch.send();
auto lease = results.get(r_lease);
auto fetched = results.get(r_get);
(void)lease.last_change_date;
fetched.wipe();
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |
| `lease_time` | `std::uint32_t` | *Lease Time*: how long the client may use the object, in seconds. |
| `last_change_date` | `std::int64_t` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
