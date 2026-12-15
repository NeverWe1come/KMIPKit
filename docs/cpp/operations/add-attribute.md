# Add Attribute (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.add_attribute` |
| Request | `AddAttributeRequest` |
| Response | `AddAttributeResponse` |

<!-- /generated -->

## Basic example

Add a comment attribute to an existing object with the shortcut:

```cpp
auto res = client.add_attribute(
    key, kmipkit::Item::text(kmipkit::spec::Tag::Comment, "billing-prod")).send();
```

## Advanced example

Add a *Link* attribute connecting two objects using `AddAttributeRequest` and `Structures::link`:

```cpp
kmipkit::AddAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.new_attribute = kmipkit::Structures::link(
    kmipkit::spec::LinkType::NextLink, next_key, client.version());
auto res = client.add_attribute(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to add the attribute to. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `Item` | **Required.** *New Attribute*: the attribute to add. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
