# Vendor extensions

Part of the [Go guide](../go.md). KMIP lets a vendor add tags and
enumeration values of its own. A program that uses only what KMIP defines
needs nothing of this page. [vendors.md](../vendors.md) has the rules, which
are the same in every language, and
[what is included](../vendors.md#what-is-included): today, the tables of one
product, Cosmian KMS. This page is how Go spells it.

| In Go | What it is |
|---|---|
| `kmipkit.VendorTag(product, name)` | A vendor's tag, found by the name the product gives it, as a `kmipkit.Tag`. |
| `kmipkit.VendorValue(product, tag, name)` | A vendor's value of an enumeration, as a number. |
| `kmipkit.VendorProduct(name)`, `kmipkit.VendorProducts()` | The full name of a product from its first word; every product the library has tables for. |
| `kmipkit.Vendor{Product: ..., Versioned: true, Major: 5, Minor: 30}` | "The server is this product", in any version or in that one. |
| `Options.Vendors`, `client.AddVendor(vendor)` | Tells a client. |
| `Attributes.Add(item)` | A vendor's attribute, sent among the others. |
| `CallOptions.Extensions` | A vendor's fields of a request, sent after the request's own. |
| `response.Extensions` | The vendor's fields of a response, as items. |
| `kmipkit.Naming`, `EncodeNaming`, `DecodeNaming` | Reading and writing an item in JSON or XML with a vendor's names. |

The package has no constants for a vendor's tags and values: they are
looked up by name, once, from the same tables the library uses. A name the
product does not have returns `false`.

## Sending

```go
func cosmianSubject(publicKey kmipkit.ID, commonName string) (*kmipkit.CertifyRequest, error) {
	const product = "Cosmian KMS"
	// An attribute with a tag of the vendor: a structure, built as an item.
	attributes, ok := kmipkit.VendorTag(product, "CertificateAttributes")
	if !ok {
		return nil, errors.New("the library does not have Cosmian's CertificateAttributes")
	}
	subject := kmipkit.Structure(attributes,
		kmipkit.TextString(kmipkit.TagCertificateSubjectCN, commonName))
	return &kmipkit.CertifyRequest{
		UniqueIdentifier: publicKey,
		Attributes:       kmipkit.NewAttributes().Add(subject),
	}, nil
}

func covercrypt() (*kmipkit.Attributes, error) {
	// A value the vendor adds to an enumeration of KMIP: AddEnumeration
	// takes the number.
	value, ok := kmipkit.VendorValue("Cosmian KMS", kmipkit.TagCryptographicAlgorithm, "CoverCrypt")
	if !ok {
		return nil, errors.New("the library does not have Cosmian's CoverCrypt")
	}
	return kmipkit.NewAttributes().AddEnumeration(kmipkit.TagCryptographicAlgorithm, value), nil
}
```

The names are the ones the product writes in JSON and XML
([the tables](../vendors.md#the-tables)).
[`examples/certificate`](../../bindings/go/examples/certificate/main.go) is
a whole program that sends a vendor's attribute (`KMIP_VENDOR=cosmian`).

A vendor's field of a request (not an attribute) goes in
`CallOptions.Extensions`, and is sent after the request's own fields:
`client.SendWith(ctx, request, response, &kmipkit.CallOptions{Extensions:
[]*kmipkit.Item{field}})`.

## Telling the client which product the server is

A client that is told checks what the product's version has before
sending, and reads the product's names in JSON and XML (writing them is
[a setting of its own](#json-and-xml))
([the version of the product](../vendors.md#the-version-of-the-product)):

```go
func toCosmian(options kmipkit.Options) (*kmipkit.Client, error) {
	options.Vendors = append(options.Vendors,
		kmipkit.Vendor{Product: "Cosmian KMS", Versioned: true, Major: 5, Minor: 30, Patch: 0})
	return kmipkit.Connect(&options)
}
```

`Product: "cosmian"` works too: a product is found by its full name or by
its first word. A product the library has no tables for is an error of the
kind `StatusInvalidArgument` when the client is made.

## Receiving

Nothing is interpreted until the program asks. A vendor's attribute arrives
among the others, as the item it is; a vendor's field of a response is in
the response's `Extensions`:

```go
func vendorAttribute(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	read, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}
	tag, _ := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	if fromVendor := read.Attributes.Get(tag); fromVendor != nil {
		fmt.Println(fromVendor)
	}
	for _, field := range read.Extensions {
		fmt.Println(field)
	}
	return nil
}
```

Printed, a vendor's tag is its number in hexadecimal (`0x540001` for
Cosmian's *CertificateAttributes*): the description uses the names of the
specification only. `EncodeNaming` writes the vendor's names.

## JSON and XML

In JSON and XML a vendor's items are written in hexadecimal unless told
otherwise, since KMIP gives them no names
([JSON and XML](../vendors.md#json-and-xml)). For a connection that is
`Options.ExtensionNames: kmipkit.ExtensionNamesByName`; for an item encoded
by hand it is a `*kmipkit.Naming`:

```go
func vendorJSON(commonName string) (*kmipkit.Item, error) {
	tag, ok := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	if !ok {
		return nil, errors.New("no such tag")
	}
	item := kmipkit.Structure(tag, kmipkit.TextString(kmipkit.TagCertificateSubjectCN, commonName))
	cosmian := &kmipkit.Naming{Vendors: []string{"Cosmian KMS"}, VendorNames: true}
	json, err := kmipkit.EncodeNaming(item, kmipkit.EncodingJSON, cosmian)
	if err != nil {
		return nil, err
	}
	return kmipkit.DecodeNaming(kmipkit.EncodingJSON, json, cosmian)
}
```

## Limits

Those of [vendors.md](../vendors.md#limits). In Go, also: a vendor's tag is
a `kmipkit.Tag` and its values plain numbers, found at run time, so the
compiler does not stop a program from giving one vendor's value to a
server of another, as the Rust types do.
