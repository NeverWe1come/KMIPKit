# Set Constraints (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_constraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

Install server-side attribute constraints on a KMIP 2.1+ server:

```cpp
kmipkit::SetConstraintsRequest req{};
req.constraints = kmipkit::Item::structure(kmipkit::spec::Tag::Constraints, {});
(void)client.set_constraints(req);
```

## Advanced example

Read the current constraints with *Get Constraints* before updating them with *Set Constraints*:

```cpp
auto current = client.get_constraints(kmipkit::GetConstraintsRequest{});
kmipkit::SetConstraintsRequest update{};
update.constraints = current.constraints;
(void)client.set_constraints(update);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `std::optional<Item>` | *Constraints* to apply from now on. An item with tag `Constraints`. |

## The response

No fields.

## What can go wrong

- **It is for the whole server**, not for this client: read the current ones first with *Get Constraints*, and expect to need an administrator's permission.
- **It replaces them all**: those not in the request are gone.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
