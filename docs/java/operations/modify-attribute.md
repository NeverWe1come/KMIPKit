# Modify Attribute (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.modifyAttribute` |
| Request | `ModifyAttributeRequest` |
| Response | `ModifyAttributeResponse` |

<!-- /generated -->

## Basic example

Changes the contact of a key that has one. If it has none, the server
refuses it: [Set Attribute](set-attribute.md) works in both cases.

```java
client.modifyAttribute(key, Item.text(Tag.CONTACT_INFORMATION, "kms-team@example.com")).send();

Item contact = client.getAttributes(key)
    .attribute(Tag.CONTACT_INFORMATION)
    .send().attributes().first(Tag.CONTACT_INFORMATION);
System.out.println(contact.textValue());
```

## Advanced example

Changes one name of a key that has several. The request says which one with
its current value, and the others stay as they are. It is also a way to
rename only if nobody did it before.

```java
static boolean rename(Client client, String key, String from, String to) {
    try {
        client.modifyAttribute(key, Structures.name(to))
            .replacing(Structures.name(from))
            .send();
        return true;
    } catch (KmipServerException refused) {
        int reason = refused.resultReason();
        if (reason == ResultReason.ATTRIBUTE_NOT_FOUND || reason == ResultReason.ITEM_NOT_FOUND) {
            return false;                         // the key has no such name now
        }
        throw refused;
    }
}
```

`Structures.name` writes the name in the form of the version of the
connection.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `currentAttribute` | `Item` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `newAttribute` | `Item` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
