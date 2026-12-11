# Re-key Key Pair (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ReKeyKeyPair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

Replaces a pair. The request names the private key.

```go
func rotatePair(
	ctx context.Context, client *kmipkit.Client, private kmipkit.ID,
) (newPrivate, newPublic kmipkit.ID, err error) {
	rotated, err := client.ReKeyKeyPair(ctx, kmipkit.NewReKeyKeyPairRequest(private))
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	fmt.Println("new private key:", rotated.PrivateKeyUniqueIdentifier)
	fmt.Println("new public key:", rotated.PublicKeyUniqueIdentifier)
	return rotated.PrivateKeyUniqueIdentifier, rotated.PublicKeyUniqueIdentifier, nil
}
```

## Advanced example

Moves a service from RSA 2048 to RSA 3072. The attributes of the request
are those that change; the rest is copied from the old pair. The new public
key then needs a certificate of its own.

```go
func strengthenPair(
	ctx context.Context, client *kmipkit.Client, private kmipkit.ID, commonName string,
) (key, certificate kmipkit.ID, err error) {
	rotated, err := client.ReKeyKeyPair(ctx, &kmipkit.ReKeyKeyPairRequest{
		PrivateKeyUniqueIdentifier: private,
		CommonAttributes:           kmipkit.NewAttributes().AddInteger(kmipkit.TagCryptographicLength, 3072),
	})
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	key = rotated.PrivateKeyUniqueIdentifier

	certified, err := client.Certify(ctx, kmipkit.NewCertifyRequest(rotated.PublicKeyUniqueIdentifier,
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)),
		kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectCN, commonName))))
	if err != nil {
		// The new pair is made, and cannot be made twice from the old one.
		return key, kmipkit.ID{}, fmt.Errorf("certify %v: %w", rotated.PublicKeyUniqueIdentifier, err)
	}
	return key, certified.UniqueIdentifier, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `PrivateKeyUniqueIdentifier` | `ID` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `Offset` | `*uint32` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `CommonAttributes` | `*Attributes` | *Common Attributes*: for both keys. |
| `PrivateKeyAttributes` | `*Attributes` | *Private Key Attributes*. |
| `PublicKeyAttributes` | `*Attributes` | *Public Key Attributes*. |
| `CommonProtectionStorageMasks` | `[]ProtectionStorageMask` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `PrivateProtectionStorageMasks` | `[]ProtectionStorageMask` | *Private Protection Storage Masks*. |
| `PublicProtectionStorageMasks` | `[]ProtectionStorageMask` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `PrivateKeyUniqueIdentifier` | `ID` | *Private Key Unique Identifier* of the new private key. |
| `PublicKeyUniqueIdentifier` | `ID` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
