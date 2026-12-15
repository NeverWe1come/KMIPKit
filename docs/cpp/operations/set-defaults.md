# Set Defaults (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_defaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

Configure default attributes for newly created objects on a KMIP 2.1+ server:

```cpp
kmipkit::SetDefaultsRequest req{};
req.defaults_information = kmipkit::Item::structure(
    kmipkit::spec::Tag::DefaultsInformation, {});
(void)client.set_defaults(req);
```

## Advanced example

Supply a *Defaults Information* structure with default object parameters and verify with *Query*:

```cpp
kmipkit::SetDefaultsRequest req{};
req.defaults_information = kmipkit::Item::structure(
    kmipkit::spec::Tag::DefaultsInformation,
    {kmipkit::Item::structure(kmipkit::spec::Tag::ObjectDefaults, {})});
(void)client.set_defaults(req);

kmipkit::QueryRequest q{};
q.query_functions = {kmipkit::spec::QueryFunction::QueryDefaultsInformation};
(void)client.query(q);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaults_information` | `std::optional<Item>` | *Defaults Information*: the new defaults. If absent, the server returns to its own. An item with tag `DefaultsInformation`. |

## The response

No fields.

## What can go wrong

- **It is for the whole server**, not for this client: expect to need an administrator's permission.
- **It replaces them all**: those not in the request are gone.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
