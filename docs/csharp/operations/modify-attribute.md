# Modify Attribute (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ModifyAttribute` |
| Request | `ModifyAttributeRequest` |
| Response | `ModifyAttributeResponse` |

<!-- /generated -->

## Basic example

Changes the contact of a key that has one. If it has none, the server
refuses it: [Set Attribute](set-attribute.md) works in both cases.

```csharp
client.ModifyAttribute(key, Item.Text(Tag.ContactInformation, "kms-team@example.com")).Send();

Item? contact = client.GetAttributes(key)
    .WithAttribute(Tag.ContactInformation)
    .Send().Attributes?.First(Tag.ContactInformation);
Console.WriteLine(contact?.TextValue);
```

## Advanced example

Changes one name of a key that has several. The request says which one with
its current value, and the others stay as they are. It is also a way to
rename only if nobody did it before.

```csharp
static bool Rename(Client client, string key, string from, string to)
{
    try
    {
        client.ModifyAttribute(key, Structures.Name(to))
            .WithReplacing(Structures.Name(from))
            .Send();
        return true;
    }
    catch (KmipServerException refused)
        when (refused.ResultReason is ResultReason.AttributeNotFound or ResultReason.ItemNotFound)
    {
        return false;                               // the key has no such name now
    }
}
```

`Structures.Name` writes the name in the form of the version of the
connection.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CurrentAttribute` | `Item?` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `NewAttribute` | `Item?` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
