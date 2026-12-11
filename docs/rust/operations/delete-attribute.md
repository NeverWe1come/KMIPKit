# Delete Attribute (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delete_attribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

This removes the *Comment* of a key.

```rust
use kmipkit::spec::Tag;

client.delete_attribute(&key, Tag::Comment).send()?;
```

## Advanced example

This removes one name of a key that has several. The request has the value to
remove, in *Current Attribute*, instead of a reference to the attribute.

```rust
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::spec::Tag;

client
    .delete_attribute(&key, Tag::Name)
    .with(|request| {
        request.attribute_reference = None;
        request.current_attribute = Some(Attribute::Name(Name::new("backups-2026")));
    })
    .send()?;

let answer = client.get_attributes(&key).attribute(Tag::Name).send()?;
println!("{} names left", answer.attributes.len());
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to delete the attribute from. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `Option<Attribute>` | *Current Attribute*: the attribute and value to delete. |
| `attribute_reference` | `Option<AttributeReference>` | *Attribute Reference*: the attribute to delete, with all its values. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
