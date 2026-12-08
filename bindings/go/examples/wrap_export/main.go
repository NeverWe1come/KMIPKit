// Take a key out of the server safely: wrapped (encrypted) with another
// key, so that it never travels or rests in the clear.
//
// The usual reason is moving a key to another system that holds the same
// wrapping key, or keeping a backup that is useless without the server.
//
//	go run ./examples/wrap_export
package main

import (
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
	"github.com/NeverWe1come/KMIPKit-Final/bindings/go/examples/internal/common"
)

// specification is how to wrap: encrypt the key bytes with the wrapping key,
// using AES Key Wrap (RFC 3394), the algorithm made for this. Key Wrapping
// Specification is a structure built as an item, with two more inside.
func specification(client *kmipkit.Client, wrappingKey string) (*kmipkit.Item, error) {
	// Inside an item, an identifier has the type the version of KMIP of the
	// connection gives it; this function chooses it.
	identifier, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, wrappingKey, client.Version())
	if err != nil {
		return nil, err
	}
	return kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
		kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
		kmipkit.Structure(kmipkit.TagEncryptionKeyInformation,
			identifier,
			kmipkit.Structure(kmipkit.TagCryptographicParameters,
				kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeNISTKeyWrap),
				kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES))),
		// Wrap the key bytes alone, not a TTLV structure around them: what
		// any other implementation of RFC 3394 unwraps.
		kmipkit.Enumeration(kmipkit.TagEncodingOption, kmipkit.EncodingOptionNoEncoding)), nil
}

func example(ctx context.Context, client *kmipkit.Client, wrappingKey, dataKey string) error {
	if err := common.Activate(ctx, client, wrappingKey); err != nil {
		return err
	}
	if err := common.Activate(ctx, client, dataKey); err != nil {
		return err
	}
	wrapping, err := specification(client, wrappingKey)
	if err != nil {
		return err
	}
	wrapped, err := client.Get(ctx, &kmipkit.GetRequest{
		UniqueIdentifier:         kmipkit.TextID(dataKey),
		KeyWrappingSpecification: wrapping,
	})
	if err != nil {
		return err
	}
	// The object is an item: a Symmetric Key, with a Key Block inside. The
	// Key Value of a wrapped key is a Byte String; of one in the clear, a
	// structure with the Key Material in it.
	block := wrapped.Object.Child(kmipkit.TagKeyBlock)
	value, ok := block.Child(kmipkit.TagKeyValue).AsBytes()
	if !ok {
		return errors.New("the server returned the key unwrapped")
	}
	// 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
	fmt.Printf("the key, wrapped: %d bytes\n", len(value))

	// The key block says how it was wrapped, for whoever unwraps it.
	method, ok := block.Child(kmipkit.TagKeyWrappingData).Child(kmipkit.TagWrappingMethod).AsEnumeration()
	if !ok {
		return errors.New("the wrapped key does not say how it was wrapped")
	}
	fmt.Printf("wrapping method: %s\n", kmipkit.WrappingMethod(method))

	// For comparison, the same key in the clear. A server lets a key out
	// like this only if it is extractable and not sensitive; many keys
	// should be neither.
	plain, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(dataKey)})
	if err != nil {
		return err
	}
	// The response holds the key: erase it once it is not needed.
	defer plain.Wipe()
	// The bytes of the key, whatever the format the server sent it in.
	key, err := kmipkit.ObjectKeyBytes(plain.Object, client.Version())
	if err != nil {
		return err
	}
	defer key.Wipe()
	fmt.Printf("the key, in the clear: %d bytes\n", len(key))
	return nil
}

func withKeys(ctx context.Context, client *kmipkit.Client) error {
	// The wrapping key: it may wrap and unwrap other keys, nothing else.
	wrappingKey, err := common.CreateAESKey(ctx, client, common.UniqueName("wrapping"),
		kmipkit.CryptographicUsageMaskWrapKey|kmipkit.CryptographicUsageMaskUnwrapKey)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, wrappingKey)
	// The key to take out.
	dataKey, err := common.CreateAESKey(ctx, client, common.UniqueName("data"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, dataKey)
	return example(ctx, client, wrappingKey, dataKey)
}

func main() {
	common.Run(withKeys)
}
