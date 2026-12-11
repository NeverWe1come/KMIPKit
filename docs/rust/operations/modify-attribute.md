# Modify Attribute (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.modify_attribute` |
| Request | `ModifyAttributeRequest` |
| Response | `ModifyAttributeResponse` |

<!-- /generated -->

## Basic example

This changes the *Contact Information* of a key, which has only one value.

```rust
use kmipkit::protocol::attributes::Attribute;

let contact = Attribute::ContactInformation("new-team@example.com".into());
client.modify_attribute(&key, contact).send()?;
```

The attribute has to exist. [Set Attribute](set-attribute.md) also works when
it does not.

## Advanced example

When an attribute has several values, the request also says which one to
change. This renames a key that has more than one name; the others do not
change.

```rust
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::spec::Tag;

let old_name = Attribute::Name(Name::new("backups-2026"));
let new_name = Attribute::Name(Name::new("backups-archive"));
client
    .modify_attribute(&key, new_name)
    .replacing(old_name)
    .send()?;

let answer = client.get_attributes(&key).attribute(Tag::Name).send()?;
for attribute in &answer.attributes {
    if let Attribute::Name(name) = attribute {
        println!("{}", name.value);
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to modify. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `Option<Attribute>` | *Current Attribute*: the value to replace, needed when the attribute has several. |
| `new_attribute` | `Attribute` | **Required.** *New Attribute*: the new value. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
