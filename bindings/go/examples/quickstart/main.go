// The first request: connect, have the server make a key, read it back and
// destroy it.
//
// This file is a whole program and uses nothing of the other examples, so
// that it can be copied as the main.go of a new module.
//
//	KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//	    go run ./examples/quickstart
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		// An error says what happened; its hint, what may fix it.
		fmt.Fprintln(os.Stderr, "error:", err)
		var failure *kmipkit.Error
		if errors.As(err, &failure) && failure.Hint != "" {
			fmt.Fprintln(os.Stderr, "hint:", failure.Hint)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	// Where the server is, from the environment. What is left at zero in
	// Options is the library's default: port 5696, TTLV over TLS.
	options := &kmipkit.Options{Host: os.Getenv("KMIP_HOST")}
	if options.Host == "" {
		options.Host = "localhost"
	}
	if port := os.Getenv("KMIP_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return fmt.Errorf("KMIP_PORT is not a port: %w", err)
		}
		options.Port = uint16(number)
	}

	// Whom to trust (the authority that signed the server's certificate)
	// and who we are (a client certificate and its private key).
	options.CAFile = os.Getenv("KMIP_CA")
	options.CertificateFile = os.Getenv("KMIP_CERT")
	options.KeyFile = os.Getenv("KMIP_KEY")

	// Connecting agrees on the newest KMIP version both ends speak. Close
	// frees the connection when run returns.
	client, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	defer client.Close()
	fmt.Println("connected, speaking KMIP", client.Version())

	// The server makes a 256-bit AES key and answers with its identifier.
	created, err := client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	})
	if err != nil {
		return err
	}
	id := created.UniqueIdentifier
	fmt.Println("created", id)

	// Get returns the object. The key is a kmipkit.Secret, which prints as
	// <redacted>; Wipe overwrites it with zeros once it is not needed, as
	// Go does not erase the memory it collects.
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: id})
	if err != nil {
		return err
	}
	defer got.Wipe()
	key, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return err
	}
	defer key.Wipe()
	fmt.Println("read it back:", len(key), "bytes of key")

	if _, err := client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id}); err != nil {
		return err
	}
	fmt.Println("destroyed", id)
	return nil
}
