# Set Attribute (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.SetAttribute` |
| Request | `SetAttributeRequest` |
| Response | `SetAttributeResponse` |

<!-- /generated -->

## Basic example

Says who to call about a key. It does not matter whether the key had a
contact before.

```csharp
client.SetAttribute(key, Item.Text(Tag.ContactInformation, "security@example.com")).Send();

Item? contact = client.GetAttributes(key)
    .WithAttribute(Tag.ContactInformation)
    .Send().Attributes?.First(Tag.ContactInformation);
Console.WriteLine(contact?.TextValue);
```

## Advanced example

Makes a key stop working in a year, so that nobody has to remember it. The
server deactivates the key by itself on its *Deactivation Date*.

```csharp
static void ExpireInOneYear(Client client, string key)
{
    DateTimeOffset end = DateTimeOffset.UtcNow.AddDays(365);
    client.SetAttribute(key, Item.DateTime(Tag.DeactivationDate, end)).Send();

    // What the server stored is what counts.
    Item stored = client.GetAttributes(key)
        .WithAttribute(Tag.DeactivationDate)
        .Send().Attributes!.First(Tag.DeactivationDate)!;
    Console.WriteLine($"the key ends on {DateTimeOffset.FromUnixTimeSeconds(stored.DateTimeValue!.Value)}");
}
```

This can be changed only while the key is *Pre-Active* or *Active*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `NewAttribute` | `Item?` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
