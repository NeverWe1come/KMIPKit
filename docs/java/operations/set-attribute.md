# Set Attribute (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.setAttribute` |
| Request | `SetAttributeRequest` |
| Response | `SetAttributeResponse` |

<!-- /generated -->

## Basic example

Says who to call about a key. It does not matter whether the key had a
contact before.

```java
client.setAttribute(key, Item.text(Tag.CONTACT_INFORMATION, "security@example.com")).send();

Item contact = client.getAttributes(key)
    .attribute(Tag.CONTACT_INFORMATION)
    .send().attributes().first(Tag.CONTACT_INFORMATION);
System.out.println(contact.textValue());
```

## Advanced example

Makes a key stop working in a year, so that nobody has to remember it. The
server deactivates the key by itself on its *Deactivation Date*.

```java
static void expireInOneYear(Client client, String key) {
    java.time.Instant end = java.time.Instant.now().plus(Duration.ofDays(365));
    client.setAttribute(key, Item.dateTime(Tag.DEACTIVATION_DATE, end)).send();

    // What the server stored is what counts.
    Item stored = client.getAttributes(key)
        .attribute(Tag.DEACTIVATION_DATE)
        .send().attributes().first(Tag.DEACTIVATION_DATE);
    System.out.println("the key ends on " + java.time.Instant.ofEpochSecond(stored.dateTimeValue()));
}
```

This can be changed only while the key is *Pre-Active* or *Active*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `newAttribute` | `Item` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
