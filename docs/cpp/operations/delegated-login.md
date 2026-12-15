# Delegated Login (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delegated_login` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

Obtain a delegated ticket with restricted rights:

```cpp
kmipkit::DelegatedLoginRequest req{};
req.rights = kmipkit::Item::structure(kmipkit::spec::Tag::Rights, {});
auto res = client.delegated_login(req);
```

## Advanced example

Request a delegated ticket capped to 10 requests and attach it as a credential on a client:

```cpp
kmipkit::DelegatedLoginRequest req{};
req.request_count = 10;
req.lease_time = kmipkit::Item::interval(kmipkit::spec::Tag::LeaseTime, 600);
req.rights = kmipkit::Item::structure(
    kmipkit::spec::Tag::Rights,
    {kmipkit::Item::enumeration(
        kmipkit::spec::Tag::Operation,
        static_cast<std::uint32_t>(kmipkit::spec::Operation::Encrypt))});

auto res = client.delegated_login(req);
client.add_credential(res.ticket);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `std::optional<Item>` | *Lease Time*: how long the ticket should last. An item with tag `LeaseTime`. |
| `request_count` | `std::optional<std::int32_t>` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `std::optional<Item>` | *Usage Limits* for the operations performed with the ticket. An item with tag `UsageLimits`. |
| `rights` | `Item` | **Required.** *Rights* the ticket gives its holder. An item with tag `Rights`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Ticket`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Few servers have it.**

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
