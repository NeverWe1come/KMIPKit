# Set Attribute (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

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

Says who answers for a key. It does not matter whether it had a contact.

```go
func setContact(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, contact string) error {
	set, err := client.SetAttribute(ctx, kmipkit.NewSetAttributeRequest(key,
		kmipkit.Text(kmipkit.TagContactInformation, contact)))
	if err != nil {
		return err
	}
	fmt.Println("contact of", set.UniqueIdentifier, "is", contact)
	return nil
}
```

## Advanced example

Makes a key expire in a year. A month before, it stops protecting new data
(*Protect Stop Date*) and only decrypts, so that there is time to change to
another key.

```go
func expireInAYear(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	end := time.Now().AddDate(1, 0, 0)
	for _, date := range []*kmipkit.Item{
		kmipkit.DateTime(kmipkit.TagDeactivationDate, end),
		kmipkit.DateTime(kmipkit.TagProtectStopDate, end.AddDate(0, -1, 0)),
	} {
		_, err := client.SetAttribute(ctx, kmipkit.NewSetAttributeRequest(key, date))
		var failure *kmipkit.Error
		if errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonWrongKeyLifecycleState {
			return fmt.Errorf("%v is already out of use: %w", key, err)
		}
		if err != nil {
			return fmt.Errorf("%v of %v: %w", date.Tag, key, err)
		}
	}
	fmt.Printf("%v expires on %s\n", key, end.Format(time.DateOnly))
	return nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `NewAttribute` | `*Item` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
