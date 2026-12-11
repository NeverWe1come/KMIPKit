# Create Group (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.CreateGroup` |
| Request | `CreateGroupRequest` |
| Response | `CreateGroupResponse` |

<!-- /generated -->

## Basic example

A group with a name.

```go
func createGroup(ctx context.Context, client *kmipkit.Client, name string) (kmipkit.ID, error) {
	created, err := client.CreateGroup(ctx, &kmipkit.CreateGroupRequest{
		Attributes: kmipkit.NewAttributes().AddName(name, kmipkit.NameTypeUninterpretedTextString),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("group:", created.UniqueIdentifier)
	return created.UniqueIdentifier, nil
}
```

## Advanced example

Puts a key that exists in a group, and lists the members. A group does not
have a list of them: each member has a *Group Link* to it, and *Locate*
finds them by that.

```go
func joinGroup(ctx context.Context, client *kmipkit.Client, key, group kmipkit.ID) ([]kmipkit.ID, error) {
	link := kmipkit.Reference(kmipkit.TagGroupLink, group.Text)
	// Add, not Set: the key may be in other groups too.
	if _, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(key, link)); err != nil {
		return nil, fmt.Errorf("%v does not join %v: %w", key, group, err)
	}

	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(
		kmipkit.WithAttribute(link),
		// Keys only: users may be in the group as well.
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey))))
	if err != nil {
		return nil, err
	}
	for _, member := range found.UniqueIdentifiers {
		fmt.Println("member:", member)
	}
	return found.UniqueIdentifiers, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Attributes` | `*Attributes` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
