# Get Attribute List (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_attribute_list` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

This prints which attributes a key has, without their values.

```rust
use kmipkit::protocol::operations::AttributeReference;

let answer = client.get_attribute_list(&key).send()?;
for reference in &answer.attribute_references {
    match reference {
        AttributeReference::Standard(tag) => println!("{tag:?}"),
        AttributeReference::Vendor { vendor_identification, attribute_name } => {
            println!("{vendor_identification} / {attribute_name}");
        }
    }
}
```

## Advanced example

This adds *Contact Information* only to the keys that do not have it. The
answer has no values, so it is small even for an object with many attributes.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::spec::Tag;

let wanted = AttributeReference::from(Tag::ContactInformation);
let keys = client.locate().name("backups").send()?.unique_identifiers;
for key in &keys {
    let present = client.get_attribute_list(key).send()?.attribute_references;
    if present.contains(&wanted) {
        println!("{key}: already has a contact");
        continue;
    }
    let contact = Attribute::ContactInformation("security@example.com".into());
    client.add_attribute(key, contact).send()?;
    println!("{key}: contact added");
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object whose attributes are listed. `None`, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |
| `attribute_references` | `Vec<AttributeReference>` | *Attribute Reference*: the attributes the object has. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
