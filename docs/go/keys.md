# Keys, certificates and attributes

Part of the [Go guide](../go.md). What a program does with the objects on a
server: creates them, finds them, changes their attributes, puts them in
use and retires them, stores keys it already has and takes keys out, and
has certificates issued. The programs are
[`key_lifecycle`](../../bindings/go/examples/key_lifecycle/main.go),
[`wrap_export`](../../bindings/go/examples/wrap_export/main.go) and
[`certificate`](../../bindings/go/examples/certificate/main.go).

## The life of a key

A key on a KMIP server has a state. It is created *Pre-Active* (nobody can
use it yet), becomes *Active*, and is revoked (*Deactivated* or
*Compromised*) when it is retired. KMIP destroys an object only in the
Pre-Active or Deactivated state (KMIP 2.1 §6.1.15), so an active key is
revoked first: that works with every server, and records why. The library
does not check the state; the server does, and not every server follows
the rule (Cosmian KMS 5.30.0 destroys an active key).

```go
func lifeOfAKey(ctx context.Context, client *kmipkit.Client, name string) error {
	// 1. Create. The server makes the key; it never has to leave it. The
	//    usage mask says what the key may do, and the server refuses the rest.
	created, err := client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName(name, kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	})
	if err != nil {
		return err
	}
	key := created.UniqueIdentifier

	// 2. Activate: from now on the key can be used.
	if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: key}); err != nil {
		return err
	}

	// 3. Rotate: a new key with the same attributes replaces this one. The
	//    server links the two, so the old one can still decrypt old data.
	rotated, err := client.ReKey(ctx, &kmipkit.ReKeyRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}

	// 4. Retire both. Revoking says why; many servers refuse to destroy
	//    an active key.
	for _, id := range []kmipkit.ID{key, rotated.UniqueIdentifier} {
		_, _ = client.Revoke(ctx, &kmipkit.RevokeRequest{
			UniqueIdentifier: id,
			RevocationReason: kmipkit.RevocationReason{
				Code: kmipkit.RevocationReasonCodeCessationOfOperation,
			}.Item(),
		})
		if _, err := client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id}); err != nil {
			return err
		}
	}
	return nil
}
```

The other operations of an object's life: *Archive* and *Recover* move it
to and from storage the server keeps apart, *Obliterate* (KMIP 3.0) removes
even its record, *Check* asks whether it may be used for something, and
*Obtain Lease* asks for a lease to use it. All are methods with the same
shape ([every operation](operations.md)).

### Other kinds of key

A key pair is created in one request, with attributes for both halves and
for each:

```go
func rsaKeyPair(ctx context.Context, client *kmipkit.Client) (private, public kmipkit.ID, err error) {
	pair, err := client.CreateKeyPair(ctx, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmRSA)).
			AddInteger(kmipkit.TagCryptographicLength, 2048),
		PrivateKeyAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskSign)),
		PublicKeyAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskVerify)),
	})
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	return pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier, nil
}
```

An elliptic-curve pair names its curve instead of a length
(`Enumeration(kmipkit.TagRecommendedCurve, kmipkit.RecommendedCurveP256)`
with `CryptographicAlgorithmECDSA` or `CryptographicAlgorithmEC`); *Re-key
Key Pair* rotates a pair. A secret that is not a key (a password, a seed)
is a *Secret Data* object, and which algorithms and lengths a server makes
is the server's to say (*Query*, or its documentation).

## Attributes

Every object has attributes: some the server sets (*State*, *Initial
Date*, *Unique Identifier*), some the client gives when it creates the
object, and some the client may change later.

```go
func attributesOf(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	// Which attributes it has: their names, as Attribute References.
	list, err := client.GetAttributeList(ctx, &kmipkit.GetAttributeListRequest{UniqueIdentifier: id})
	if err != nil {
		return err
	}
	fmt.Println(len(list.AttributeReferences), "attributes")

	// Their values: those asked for, or all of them with no reference.
	read, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{UniqueIdentifier: id})
	if err != nil {
		return err
	}
	if name, ok := read.Attributes.Name(); ok {
		fmt.Println("name:", name)
	}
	if length, ok := read.Attributes.Get(kmipkit.TagCryptographicLength).AsInteger(); ok {
		fmt.Println("length:", length)
	}
	return nil
}
```

Changing them, one per request:

```go
func changeAttributes(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	// Set: the attribute gets this value, whether it had one or not.
	if _, err := client.SetAttribute(ctx, &kmipkit.SetAttributeRequest{
		UniqueIdentifier: id,
		NewAttribute:     kmipkit.Text(kmipkit.TagContactInformation, "security@example.com"),
	}); err != nil {
		return err
	}
	// Add: one more value of an attribute that can have several.
	if _, err := client.AddAttribute(ctx, &kmipkit.AddAttributeRequest{
		UniqueIdentifier: id,
		NewAttribute:     kmipkit.Text(kmipkit.TagObjectGroup, "backups"),
	}); err != nil {
		return err
	}
	// A Name: a structure in KMIP 2.x, a text in 3.0; Name writes it, and
	// the library sends it as the connection's version does.
	if _, err := client.AddAttribute(ctx, &kmipkit.AddAttributeRequest{
		UniqueIdentifier: id,
		NewAttribute:     kmipkit.Name("payroll-2026"),
	}); err != nil {
		return err
	}
	// Modify: this value becomes that one.
	if _, err := client.ModifyAttribute(ctx, &kmipkit.ModifyAttributeRequest{
		UniqueIdentifier: id,
		CurrentAttribute: kmipkit.Text(kmipkit.TagObjectGroup, "backups"),
		NewAttribute:     kmipkit.Text(kmipkit.TagObjectGroup, "archives"),
	}); err != nil {
		return err
	}
	// Delete: by its value, or every value by reference.
	_, err := client.DeleteAttribute(ctx, &kmipkit.DeleteAttributeRequest{
		UniqueIdentifier:   id,
		AttributeReference: kmipkit.Enumeration(kmipkit.TagAttributeReference, kmipkit.TagContactInformation),
	})
	return err
}
```

Which attributes a client may set, and on which objects, is the
specification's (and then the server's) rule: an attribute the server sets
itself is refused with `ResultReasonPermissionDenied` or
`ResultReasonAttributeReadOnly`. *Adjust Attribute* changes a number or a
date by an amount; the *Name* of KMIP 3.0 is a text, of 2.x a structure,
which `Name`, `AddName` and `Attributes.Name` handle for both.

## Finding objects: Locate

*Locate* takes attributes and returns the identifiers of the objects that
have all of them. A program usually keeps the name of a key, not the
identifier the server chose:

```go
func byName(ctx context.Context, client *kmipkit.Client, name string) ([]kmipkit.ID, error) {
	found, err := client.Locate(ctx, &kmipkit.LocateRequest{
		Attributes: kmipkit.NewAttributes().AddName(name, kmipkit.NameTypeUninterpretedTextString),
	})
	if err != nil {
		return nil, err
	}
	return found.UniqueIdentifiers, nil
}

func activeAESKeys(ctx context.Context, client *kmipkit.Client) ([]kmipkit.ID, error) {
	limit := int32(100)
	found, err := client.Locate(ctx, &kmipkit.LocateRequest{
		MaximumItems: &limit,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)).
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive)),
	})
	if err != nil {
		return nil, err
	}
	return found.UniqueIdentifiers, nil
}
```

`MaximumItems` and `OffsetItems` page through many results;
`LocatedItems`, when the server says it, is how many there are in all. An
empty result is not an error. How a server matches (a name exactly, a date
as a range) is the specification's, and servers differ in what they index:
a *Locate* by an attribute the server does not search by returns nothing
rather than an error.

## Getting keys in and out

### Storing a key you have: Register

```go
func registerAESKey(ctx context.Context, client *kmipkit.Client, material kmipkit.Secret) (kmipkit.ID, error) {
	registered, err := client.Register(ctx, &kmipkit.RegisterRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
		Object: kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType:          kmipkit.KeyFormatTypeRaw,
			KeyMaterial:            material,
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
			CryptographicLength:    int32(8 * len(material)),
		}}.Item(),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	return registered.UniqueIdentifier, nil
}
```

The object is the managed object of KMIP: a *Symmetric Key* holds a *Key
Block*, which holds the *Key Format Type*, the *Key Value* with the *Key
Material*, the algorithm and the length. `SymmetricKey`, `KeyBlock` and the
other objects write it as the specification does, the same as the Rust
API; their `Item` is the `*Item` the request takes, and a field left out
that the object needs (no format, no material) gives nil, which the
request then refuses as a required field. The other objects *Register*
takes:

```go
func otherObjects(privateKeyPKCS8, password []byte, certificateDER []byte) []*kmipkit.Item {
	return []*kmipkit.Item{
		kmipkit.PrivateKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypePKCS8, KeyMaterial: privateKeyPKCS8,
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmRSA, CryptographicLength: 2048,
		}}.Item(),
		kmipkit.PublicKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeX509, KeyMaterial: certificateDER,
		}}.Item(),
		kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword, KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: password,
		}}.Item(),
		kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509, CertificateValue: certificateDER}.Item(),
	}
}
```

Each goes in `RegisterRequest.Object` with its `ObjectType`
(`ObjectTypePrivateKey`, `ObjectTypePublicKey`, `ObjectTypeSecretData`,
`ObjectTypeCertificate`). An object of a structure these do not write (a
wrapped key block, a split key) is built from items as any other structure
([items](requests.md#items-any-structure-of-kmip)). The C copy of the
material is erased when the call returns; the program's own copy is the
program's to `Wipe`, and the item's (`Item.Wipe`) too.

### Taking a key out: Get, wrapped or in the clear

`Get` returns the object. In the clear, `ObjectKeyBytes` takes its bytes
out, whatever format the server sent it in:

```go
func keyInTheClear(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) (kmipkit.Secret, error) {
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: id})
	if err != nil {
		return nil, err
	}
	defer got.Wipe() // the response holds the key: erase it once it is not needed
	return kmipkit.ObjectKeyBytes(got.Object, client.Version())
}
```

A server gives a key in the clear only if it is *Extractable* and not
*Sensitive*; many keys should be neither. Wrapped, the server encrypts it
with another key it holds first, and the key never leaves in the clear:

```go
func keyWrapped(ctx context.Context, client *kmipkit.Client, id kmipkit.ID, wrappingKey string) ([]byte, error) {
	// Inside an item, an identifier has the type the version gives it.
	wrapper, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, wrappingKey, client.Version())
	if err != nil {
		return nil, err
	}
	got, err := client.Get(ctx, &kmipkit.GetRequest{
		UniqueIdentifier: id,
		KeyWrappingSpecification: kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
			kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
			kmipkit.Structure(kmipkit.TagEncryptionKeyInformation,
				wrapper,
				kmipkit.Structure(kmipkit.TagCryptographicParameters,
					kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeNISTKeyWrap),
					kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES))),
			// The key bytes alone, not a TTLV structure around them: what any
			// other implementation of RFC 3394 unwraps.
			kmipkit.Enumeration(kmipkit.TagEncodingOption, kmipkit.EncodingOptionNoEncoding)),
	})
	if err != nil {
		return nil, err
	}
	// The Key Value of a wrapped key is a Byte String.
	wrapped, ok := got.Object.Child(kmipkit.TagKeyBlock).Child(kmipkit.TagKeyValue).AsBytes()
	if !ok {
		return nil, errors.New("the server returned the key unwrapped")
	}
	return wrapped, nil
}
```

`KeyFormatType` asks for another format (`KeyFormatTypePKCS8`,
`KeyFormatTypeTransparentSymmetricKey`...). *Export* (KMIP 2.1 and later)
is *Get* with the attributes of the object besides; *Import* is *Register*
of what *Export* gave, on the same or another server, keeping the
identifier.

## Certificates

A server that is a certificate authority issues certificates for the
public keys it holds:

```go
func selfSigned(ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID) (*x509.Certificate, error) {
	certified, err := client.Certify(ctx, &kmipkit.CertifyRequest{
		UniqueIdentifier: publicKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)).
			AddText(kmipkit.TagCertificateSubjectCN, "backup-service").
			AddText(kmipkit.TagCertificateSubjectO, "Example"),
	})
	if err != nil {
		return nil, err
	}
	// A certificate is a managed object like a key: Get returns it, in DER.
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: certified.UniqueIdentifier})
	if err != nil {
		return nil, err
	}
	der, ok := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	if !ok {
		return nil, fmt.Errorf("%v is not a certificate", certified.UniqueIdentifier)
	}
	return x509.ParseCertificate(der)
}
```

Without an issuer, the certificate is signed with the private key of the
same pair: self-signed. The DER is what `crypto/x509` reads and
`pem.Encode` writes as PEM, as the example does. *Re-certify* renews one.
How the subject is given differs between servers: KMIP 2.x has an attribute
per field, as above; Cosmian KMS 5.30.0 reads it from a structure of its
own ([discrepancy D13](../interop/cosmian-kms-5.30.0-discrepancies.md),
[vendor extensions](vendors.md)); `examples/certificate` does either.
