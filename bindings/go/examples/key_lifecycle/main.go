// The life of a key: create it, find it by name, put it in use, rotate it,
// retire it and destroy it.
//
// A key on a KMIP server has a state. It is created Pre-Active (nobody can
// use it yet), becomes Active, and must be revoked (Deactivated or
// Compromised) before it can be destroyed. The server enforces the order.
//
//	go run ./examples/key_lifecycle
package main

import (
	"context"
	"fmt"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
	"github.com/NeverWe1come/KMIPKit-Final/bindings/go/examples/internal/common"
)

func printState(ctx context.Context, client *kmipkit.Client, key string) error {
	// Ask for the attributes wanted, by tag; without any, the server returns
	// all of them. An Attribute Reference is an item: an Enumeration whose
	// value is the tag of the attribute.
	read, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    kmipkit.TextID(key),
		AttributeReferences: []*kmipkit.Item{kmipkit.Enumeration(kmipkit.TagAttributeReference, kmipkit.TagState)},
	})
	if err != nil {
		return err
	}
	if value, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok {
		fmt.Printf("state: %s\n", kmipkit.State(value))
	}
	return nil
}

func example(ctx context.Context, client *kmipkit.Client) (err error) {
	name := common.UniqueName("lifecycle")
	// The two keys of this example; "" until the server has made them.
	var key, rotated string
	defer func() {
		if err != nil {
			// Something failed on the way: leave nothing behind all the same.
			common.Retire(ctx, client, key)
			common.Retire(ctx, client, rotated)
		}
	}()

	// 1. Create. The server makes the key; it never has to leave it. The
	//    usage mask says what the key may do, and the server refuses the
	//    rest. The attributes of the key are a list, built one by one: the
	//    tag says which attribute, the function which type its value has.
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 256).
		AddName(name, kmipkit.NameTypeUninterpretedTextString).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	created, err := client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes,
	})
	if err != nil {
		return err
	}
	// A response is a Go value: it stays after the call, like any other.
	key = created.UniqueIdentifier.Text
	fmt.Printf("created %s\n", key)

	// 2. Find it again. A program usually keeps the name, not the identifier
	//    the server chose. Locate takes the attributes the objects wanted
	//    have.
	found, err := client.Locate(ctx, &kmipkit.LocateRequest{
		Attributes: kmipkit.NewAttributes().AddName(name, kmipkit.NameTypeUninterpretedTextString),
	})
	if err != nil {
		return err
	}
	for _, id := range found.UniqueIdentifiers {
		fmt.Printf("found by name: %s\n", id)
	}

	// 3. Activate: from now on the key can be used.
	if err = common.Activate(ctx, client, key); err != nil {
		return err
	}
	if err = printState(ctx, client, key); err != nil {
		return err
	}

	// 4. Rotate: a new key with the same attributes replaces this one. The
	//    server links the two, so the old one can still decrypt old data.
	replaced, err := client.ReKey(ctx, &kmipkit.ReKeyRequest{UniqueIdentifier: kmipkit.TextID(key)})
	if err != nil {
		return err
	}
	rotated = replaced.UniqueIdentifier.Text
	fmt.Printf("rotated: %s is replaced by %s\n", key, rotated)

	// 5. Retire both. Revoking says why; an active key cannot be destroyed.
	for _, id := range []string{key, rotated} {
		// The replacement may not have been activated by the server.
		_, _ = client.Revoke(ctx, &kmipkit.RevokeRequest{
			UniqueIdentifier: kmipkit.TextID(id),
			RevocationReason: common.RevocationReason("the example is over"),
		})
		if _, err = client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)}); err != nil {
			return err
		}
		fmt.Printf("destroyed %s\n", id)
	}
	return nil
}

func main() {
	common.Run(example)
}
