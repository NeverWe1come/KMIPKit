# Create User (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.CreateUser` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

A user with a name, linked to a credential that is already in the server.

```go
func createUser(
	ctx context.Context, client *kmipkit.Client, name string, credential kmipkit.ID,
) (kmipkit.ID, error) {
	created, err := client.CreateUser(ctx, &kmipkit.CreateUserRequest{
		Attributes: kmipkit.NewAttributes().
			AddName(name, kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Reference(kmipkit.TagCredentialLink, credential.Text)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("user:", created.UniqueIdentifier)
	return created.UniqueIdentifier, nil
}
```

## Advanced example

A new person in a team: the credential first, then the user linked to it
and to the group. If the user cannot be made, the credential is destroyed:
one without an owner must not stay in the server.

```go
func enroll(
	ctx context.Context, client *kmipkit.Client, name, password string, group kmipkit.ID,
) (kmipkit.ID, error) {
	credential, err := client.CreateCredential(ctx, &kmipkit.CreateCredentialRequest{
		CredentialType: kmipkit.CredentialTypePassword,
		Credential: kmipkit.Structure(kmipkit.TagPasswordCredential,
			kmipkit.Text(kmipkit.TagPassword, password)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	user, err := client.CreateUser(ctx, &kmipkit.CreateUserRequest{
		Attributes: kmipkit.NewAttributes().
			AddName(name, kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Reference(kmipkit.TagCredentialLink, credential.UniqueIdentifier.Text)).
			Add(kmipkit.Reference(kmipkit.TagGroupLink, group.Text)),
	})
	if err != nil {
		// Also if ctx has ended by now.
		undo := context.WithoutCancel(ctx)
		if _, failed := client.Destroy(undo, kmipkit.NewDestroyRequest(credential.UniqueIdentifier)); failed != nil {
			err = errors.Join(err, fmt.Errorf("credential %v is still there: %w", credential.UniqueIdentifier, failed))
		}
		return kmipkit.ID{}, fmt.Errorf("user %q: %w", name, err)
	}
	return user.UniqueIdentifier, nil
}
```

`password` comes from who is enrolled or from a generator, never from the
source of the program.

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

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
