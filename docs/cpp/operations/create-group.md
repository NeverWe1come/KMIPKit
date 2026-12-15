# Create Group (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_group` |
| Request | `CreateGroupRequest` |
| Response | `CreateGroupResponse` |

<!-- /generated -->

## Basic example

Create a group on a KMIP 3.0 server:

```cpp
kmipkit::CreateGroupRequest req{};
req.attributes = kmipkit::Attributes{}.name("payments-operators");
auto res = client.create_group(req);
```

## Advanced example

Create a group with descriptive metadata and print the assigned identifier:

```cpp
kmipkit::CreateGroupRequest req{};
req.attributes = kmipkit::Attributes{}
    .name("kms-admins")
    .add_text(kmipkit::spec::Tag::Comment, "Hardware security administrators");
auto res = client.create_group(req);
std::cout << "Group ID: " << res.unique_identifier.text << '\n';
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Attributes` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
