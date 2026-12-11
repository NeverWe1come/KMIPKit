# Create Group (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

This creates a group with a name.

```rust
let group = client.create_group().name("backup-keys").send()?;
println!("created {}", group.unique_identifier);
```

## Advanced example

An object joins a group with a *Group Link*. This puts a key that already
exists in a new group, and then lists the members of the group.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;

let group = client.create_group().name("backup-keys").send()?.unique_identifier;
let link = Identifier::Reference(group.to_string());
client.add_attribute(&key, Attribute::GroupLink(link.clone())).send()?;

let members = client.locate().group_link(link).send()?.unique_identifiers;
for member in &members {
    println!("{member}");
}
```

For a new key, give the link when you create it: `.group_link(...)` on
`create_aes_key`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Vec<Attribute>` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
