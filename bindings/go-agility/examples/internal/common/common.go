// Package common is what the examples share: how to connect to the server
// the environment names, as the examples of the core do, a unique name,
// and how to leave nothing behind. Not an example itself.
//
//	KMIP_HOST              Host name of the server.            localhost
//	KMIP_PORT              Port.                               5696
//	KMIP_CA                PEM file with the authority that    the system's
//	                       signed the server's certificate.
//	KMIP_CERT, KMIP_KEY    PEM files with the client           none
//	                       certificate and its key.
package common

import (
	"context"
	"fmt"
	"os"
	"strconv"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

// Required is a variable that must be set; the program ends if it is not.
func Required(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fmt.Fprintf(os.Stderr, "error: %s is not set\n", name)
		os.Exit(1)
	}
	return value
}

// Options is how to connect to the server the environment names, every
// request going through hook.
func Options(hook kmipkit.RequestHook) *kmipkit.Options {
	options := &kmipkit.Options{Host: os.Getenv("KMIP_HOST"), CAFile: os.Getenv("KMIP_CA"), RequestHook: hook}
	if options.Host == "" {
		options.Host = "localhost"
	}
	options.CertificateFile, options.KeyFile = os.Getenv("KMIP_CERT"), os.Getenv("KMIP_KEY")
	if port := os.Getenv("KMIP_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			fmt.Fprintf(os.Stderr, "KMIP_PORT is not a port number: %s\n", port)
			os.Exit(1)
		}
		options.Port = uint16(number)
	}
	return options
}

// UniqueName is a name no other run of the example has.
func UniqueName(what string) string {
	return fmt.Sprintf("kmipkit-example-%s-%d", what, os.Getpid())
}

// SymmetricKey is a symmetric key of algorithm, written by the program, not
// by a recipe.
func SymmetricKey(algorithm kmipkit.CryptographicAlgorithm, length int32) *kmipkit.CreateRequest {
	return &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			AddEnumeration(kmipkit.TagCryptographicAlgorithm, uint32(algorithm)).
			AddInteger(kmipkit.TagCryptographicLength, length),
	}
}

// Retire removes an object from the server whatever state it is in; ""
// is accepted.
func Retire(ctx context.Context, client *kmipkit.Client, id string) {
	if id == "" {
		return
	}
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.Item()
	if _, err := client.Retire(ctx, kmipkit.TextID(id), reason); err != nil {
		fmt.Fprintf(os.Stderr, "could not destroy %s: %v\n", id, err)
	}
}

// Exit ends the program with err, if not nil.
func Exit(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// Refused is the message of err if the request hook refused it, or "".
func Refused(err error) string {
	failure, ok := err.(*kmipkit.Error)
	if !ok || failure.Kind != kmipkit.StatusRefused {
		return ""
	}
	return failure.Message
}
