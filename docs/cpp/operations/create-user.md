# Create User (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_user` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

Create a user on a KMIP 3.0 server:

```cpp
kmipkit::CreateUserRequest req{};
req.attributes = kmipkit::Attributes{}.name("alice");
auto res = client.create_user(req);
```

## Advanced example

Create a user with additional metadata attributes and check the returned identifier:

```cpp
kmipkit::CreateUserRequest req{};
req.attributes = kmipkit::Attributes{}
    .name("svc-payments")
    .add_text(kmipkit::spec::Tag::Comment, "Automated billing service");
auto res = client.create_user(req);
std::cout << "User ID: " << res.unique_identifier.text << '\n';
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

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
