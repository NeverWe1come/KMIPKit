// Connect to a KMIP server with mutual TLS and ask it what it can do.
//
// This is the first thing to run against a new server: if it works, the
// certificates are right, and it prints which KMIP versions and operations
// the server offers.
//
//	KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//	    go run ./examples/connect
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
	"github.com/NeverWe1come/KMIPKit-Final/bindings/go/examples/internal/common"
)

// names writes the names of the values of a list, separated by commas.
func names[T fmt.Stringer](values []T) string {
	texts := make([]string, len(values))
	for i, value := range values {
		texts[i] = value.String()
	}
	return strings.Join(texts, ", ")
}

func example(ctx context.Context) error {
	host := os.Getenv("KMIP_HOST")
	if host == "" {
		host = "localhost"
	}

	// What is left at zero in Options is the default of the library.
	options := &kmipkit.Options{Host: host}

	// Mutual TLS: the client checks the server's certificate against an
	// authority, and proves who it is with a certificate of its own. Most
	// KMIP servers identify the user by that certificate.
	options.CAFile = os.Getenv("KMIP_CA") // if "", the authorities of the system
	if os.Getenv("KMIP_CERT") != "" && os.Getenv("KMIP_KEY") != "" {
		options.CertificateFile = os.Getenv("KMIP_CERT")
		options.KeyFile = os.Getenv("KMIP_KEY")
	}

	// TTLV over TLS on port 5696 is what every KMIP server offers. Others:
	//   options.Port = 9998; options.HTTPS = true     messages in HTTPS requests
	//   options.Encoding = kmipkit.EncodingJSON       JSON instead of TTLV
	//   options.Versions = []kmipkit.Version{kmipkit.Version21}
	//                                                 do not ask, speak this version
	//   options.Username, options.Password            a user name and password too
	if port, err := strconv.ParseUint(os.Getenv("KMIP_PORT"), 10, 16); err == nil {
		options.Port = uint16(port)
	}

	// Connecting agrees on the newest KMIP version both ends speak.
	client, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	// Close frees the connection; a forgotten client is closed by the
	// garbage collector, but at a time nobody chooses.
	defer client.Close()
	fmt.Printf("connected to %s, speaking KMIP %s\n", host, client.Version())

	versions, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	if err != nil {
		return err
	}
	spoken := make([]string, 0, len(versions.ProtocolVersions))
	for _, version := range versions.ProtocolVersions {
		// A Protocol Version is a structure, read as an item: two Integers.
		major, _ := version.Child(kmipkit.TagProtocolVersionMajor).AsInteger()
		minor, _ := version.Child(kmipkit.TagProtocolVersionMinor).AsInteger()
		spoken = append(spoken, fmt.Sprintf("%d.%d", major, minor))
	}
	fmt.Printf("the server speaks KMIP %s\n", strings.Join(spoken, ", "))

	answer, err := client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{
		kmipkit.QueryFunctionQueryServerInformation,
		kmipkit.QueryFunctionQueryOperations,
		kmipkit.QueryFunctionQueryObjects,
	}})
	if err != nil {
		return err
	}
	if answer.VendorIdentification != nil {
		fmt.Printf("vendor: %s\n", *answer.VendorIdentification)
	}
	// An enumeration value prints as the name the specification gives it.
	fmt.Printf("operations: %s\n", names(answer.Operations))
	fmt.Printf("object types: %s\n", names(answer.ObjectTypes))
	return nil
}

func main() {
	common.Exit(example(context.Background()))
}
