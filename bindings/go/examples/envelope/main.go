// Envelope encryption: seal data here with a key of its own, used once,
// that a key of the KMS protects.
//
// The KMS sees 32 bytes per message, never the data, and its key never
// leaves it. The context ("table=users;column=iban") is not stored: data
// opens only with the context it was sealed with. docs/envelope.md says
// when to use this, and how.
//
//	go run ./examples/envelope
package main

import (
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func example(client *kmipkit.Client, key string) error {
	iban := []byte("ES91 2100 0418 4502 0005 1332")
	context := []byte("table=users;column=iban")
	envelope, err := kmipkit.NewEnvelope(key)
	if err != nil {
		return err
	}
	defer envelope.Close()

	// One Encrypt of the KMS: it encrypts the data key, not the data.
	sealed, err := envelope.Seal(client, iban, context)
	if err != nil {
		return err
	}
	// What the sealed data says of itself, without the KMS.
	info, err := kmipkit.EnvelopeInfo(sealed)
	if err != nil {
		return err
	}
	named := info.Key
	if named == key {
		named = "created here"
	}
	fmt.Printf("%d bytes sealed to %d, under the KMS key %s\n", len(iban), len(sealed), named)

	// One Decrypt of the KMS. A Secret prints as <redacted>; Wipe erases it.
	opened, err := envelope.Open(client, sealed, context)
	if err != nil {
		return err
	}
	defer opened.Wipe()
	fmt.Printf("opened: %s\n", []byte(opened))

	// With another context it does not open.
	_, err = envelope.Open(client, sealed, []byte("table=users;column=name"))
	var failed *kmipkit.Error
	if !errors.As(err, &failed) || failed.Kind != kmipkit.StatusIntegrity {
		return fmt.Errorf("with another context: %v", err)
	}
	fmt.Printf("with another context: %v\n", failed.Kind)
	return nil
}

func withKey(ctx context.Context, client *kmipkit.Client) error {
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("envelope"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	if err := common.Activate(ctx, client, key); err != nil {
		return err
	}
	return example(client, key)
}

func main() {
	common.Run(withKey)
}
