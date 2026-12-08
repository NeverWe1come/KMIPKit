// Sign with a private key that never leaves the server, and verify the
// signature.
//
//	go run ./examples/sign
package main

import (
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
	"github.com/NeverWe1come/KMIPKit-Final/bindings/go/examples/internal/common"
)

// pss is RSASSA-PSS with SHA-256. Saying it in every request, instead of
// relying on what the server does by default, gives the same signature
// scheme on every server.
func pss() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagPaddingMethod, kmipkit.PaddingMethodPSS),
		kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, kmipkit.HashingAlgorithmSHA256),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmRSA))
}

// verify says whether signature is the signature of data, as the server says.
func verify(ctx context.Context, client *kmipkit.Client, publicKey string, parameters *kmipkit.Item,
	data string, signature []byte) (bool, error) {
	verified, err := client.SignatureVerify(ctx, &kmipkit.SignatureVerifyRequest{
		UniqueIdentifier:        kmipkit.TextID(publicKey),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes([]byte(data)),
		SignatureData:           signature,
	})
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}

func example(ctx context.Context, client *kmipkit.Client, privateKey, publicKey string) error {
	if err := common.Activate(ctx, client, privateKey); err != nil {
		return err
	}
	if err := common.Activate(ctx, client, publicKey); err != nil {
		return err
	}
	parameters := pss()
	document := "pay 100 to Ana"

	signed, err := client.Sign(ctx, &kmipkit.SignRequest{
		UniqueIdentifier:        kmipkit.TextID(privateKey),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes([]byte(document)),
	})
	if err != nil {
		return err
	}
	if signed.SignatureData == nil {
		return errors.New("the server did not return the signature")
	}
	fmt.Printf("signature of %d bytes\n", len(signed.SignatureData))

	// Anyone with the public key can verify: here the server does. (The
	// public key can also be fetched with Get and used locally.)
	valid, err := verify(ctx, client, publicKey, parameters, document, signed.SignatureData)
	if err != nil {
		return err
	}
	fmt.Printf("the document: valid = %t\n", valid)
	valid, err = verify(ctx, client, publicKey, parameters, "pay 900 to Ana", signed.SignatureData)
	if err != nil {
		return err
	}
	fmt.Printf("another document: valid = %t\n", valid)
	return nil
}

func withKeyPair(ctx context.Context, client *kmipkit.Client) error {
	// A key pair is two objects: the private key signs, the public key
	// verifies. Each gets its own usage mask; what both share goes in the
	// common attributes.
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
		return err
	}
	privateKey := pair.PrivateKeyUniqueIdentifier.Text
	publicKey := pair.PublicKeyUniqueIdentifier.Text
	defer common.Retire(ctx, client, publicKey)
	defer common.Retire(ctx, client, privateKey)
	return example(ctx, client, privateKey, publicKey)
}

func main() {
	common.Run(withKeyPair)
}
