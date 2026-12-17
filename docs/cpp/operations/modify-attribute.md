# Modify Attribute (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Replace a comment attribute value using the shortcut:

```cpp
auto res = client.modify_attribute(
    key, kmipkit::Item::text(kmipkit::spec::Tag::Comment, "updated-note")).send();
```

## Advanced example

Replace one value with another by supplying both `current_attribute` and `new_attribute`, which an attribute with several values needs:

```cpp
kmipkit::ModifyAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.current_attribute = kmipkit::Item::text(kmipkit::spec::Tag::Comment, "old-note");
req.new_attribute = kmipkit::Item::text(kmipkit::spec::Tag::Comment, "new-note");
auto res = client.modify_attribute(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `std::optional<Item>` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `new_attribute` | `Item` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
