# Set Attribute (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.set_attribute` |
| Request | `SetAttributeRequest` |
| Response | `SetAttributeResponse` |

<!-- /generated -->

## Basic example

This sets who to ask about a key. It replaces the value if there is one, and
adds it if there is none.

```rust
use kmipkit::protocol::attributes::Attribute;

let contact = Attribute::ContactInformation("security@example.com".into());
client.set_attribute(&key, contact).send()?;
```

## Advanced example

This makes a key stop protecting data in one year, whoever uses it. The server
deactivates the key when its *Deactivation Date* arrives.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::Tag;

let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let in_one_year = now + 365 * 24 * 60 * 60;
client
    .set_attribute(&key, Attribute::DeactivationDate(in_one_year))
    .send()?;

let answer = client.get_attributes(&key).attribute(Tag::DeactivationDate).send()?;
match answer.attributes.first() {
    Some(Attribute::DeactivationDate(date)) => {
        println!("{key} ends in {} days", (date - now) / (24 * 60 * 60));
    }
    _ => return Err("the server did not keep the date".into()),
}
```

The key must be *Pre-Active* or *Active*. After the date it can still decrypt.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to set the attribute of. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `Attribute` | **Required.** *New Attribute*: the attribute and its new value. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
