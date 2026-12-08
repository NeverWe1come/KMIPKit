// Encrypt and decrypt with a key that never leaves the server.
//
// The program sends the data and gets the ciphertext back; it never sees
// the key. This is what a KMS is for: nothing that runs the program can
// leak the key, and the server decides who may use it.
//
//	go run ./examples/encrypt
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
	"github.com/NeverWe1come/KMIPKit-Final/bindings/go/examples/internal/common"
)

// gcm is how to encrypt: AES in GCM mode, which also authenticates the data.
// Cryptographic Parameters is a structure built as an item, field by field,
// in any order: the library writes the fields as the specification orders
// them.
func gcm() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES))
}

func example(ctx context.Context, client *kmipkit.Client, key string) error {
	parameters := gcm()
	plaintext := []byte("the invoice of March")
	// Data that is authenticated but not encrypted: decrypting with other
	// additional data fails.
	context42 := []byte("customer 42")

	encrypted, err := client.Encrypt(ctx, &kmipkit.EncryptRequest{
		UniqueIdentifier:                      kmipkit.TextID(key),
		CryptographicParameters:               parameters,
		Data:                                  kmipkit.DataBytes(plaintext),
		AuthenticatedEncryptionAdditionalData: context42,
	})
	if err != nil {
		return err
	}
	// Three things come back, and all three are needed to decrypt: store
	// them together. None of them is secret.
	if encrypted.Data == nil || encrypted.IvCounterNonce == nil || encrypted.AuthenticatedEncryptionTag == nil {
		return errors.New("the server did not return the ciphertext, an IV and a tag")
	}
	fmt.Printf("%d bytes encrypted to %d (IV %d bytes, tag %d bytes)\n", len(plaintext),
		len(encrypted.Data), len(encrypted.IvCounterNonce), len(encrypted.AuthenticatedEncryptionTag))

	decrypt := &kmipkit.DecryptRequest{
		UniqueIdentifier:                      kmipkit.TextID(key),
		CryptographicParameters:               parameters,
		Data:                                  kmipkit.DataBytes(encrypted.Data),
		IvCounterNonce:                        encrypted.IvCounterNonce,
		AuthenticatedEncryptionTag:            encrypted.AuthenticatedEncryptionTag,
		AuthenticatedEncryptionAdditionalData: context42,
	}
	decrypted, err := client.Decrypt(ctx, decrypt)
	if err != nil {
		return err
	}
	// The plaintext is a secret: its type, kmipkit.Secret, prints as
	// <redacted>, and Wipe erases it when it is no longer needed.
	defer decrypted.Wipe()
	if !bytes.Equal(decrypted.Data, plaintext) {
		return errors.New("the server did not return the plaintext")
	}
	fmt.Printf("decrypted: %s\n", []byte(decrypted.Data))

	// With another context the server refuses: the data was tampered with.
	decrypt.AuthenticatedEncryptionAdditionalData = []byte("customer 43")
	if _, err := client.Decrypt(ctx, decrypt); err == nil {
		return errors.New("with another context: accepted")
	} else {
		fmt.Printf("with another context: refused (%v)\n", err)
	}
	return nil
}

func withKey(ctx context.Context, client *kmipkit.Client) error {
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("encrypt"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	if err := common.Activate(ctx, client, key); err != nil {
		return err
	}
	return example(ctx, client, key)
}

func main() {
	common.Run(withKey)
}
