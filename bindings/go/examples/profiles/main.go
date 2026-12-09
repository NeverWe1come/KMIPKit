// Talk to two servers that need different things, with the same code.
//
// Each server gets its own Options; one of them a server profile, the
// settings the library keeps for a product at a version (masks written as
// numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0). The
// code that uses them never asks which server it talks to. One request then
// says something of its own, before what its connection says.
//
//	KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
//	    go run ./examples/profiles
//
// The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
// that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
// (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
// JSON), with the profile KMIP_PROFILE names: the product and its version
// (Cosmian KMS 5.30.0 if not set).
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

// server is one server, by what the program calls it, with its options.
type server struct {
	name    string
	options *kmipkit.Options
}

func servers() ([]server, error) {
	standard := common.Options()
	named := common.Variable("KMIP_PROFILE")
	if named == "" {
		named = "Cosmian KMS 5.30.0"
	}
	cut := strings.LastIndex(named, " ")
	product, version := named[:max(cut, 0)], named[cut+1:]
	// A profile the library does not have, or a version it was not prepared
	// for, is an error here, before anything is sent: its message names the
	// versions the library knows.
	profile, err := kmipkit.FindProfile(product, version)
	if err != nil {
		return nil, err
	}
	profiled := *standard
	profiled.Profile = profile
	if port := common.Variable("KMIP_PROFILE_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			fmt.Fprintf(os.Stderr, "KMIP_PROFILE_PORT is not a port number: %s\n", port)
			os.Exit(1)
		}
		profiled.Port = uint16(number)
	}
	if common.Variable("KMIP_PROFILE_HTTPS") != "" {
		profiled.HTTPS = true
		profiled.Encoding = kmipkit.EncodingJSON
	}
	return []server{{"the standard", standard}, {profile.String(), &profiled}}, nil
}

// use does the same work, whatever the server: create a key, read it back,
// destroy it.
func use(ctx context.Context, client *kmipkit.Client) error {
	usage := kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("profiles"), usage)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	// One request may say more than its connection: this one keeps apart
	// the attributes of the answer it cannot read, instead of failing
	// (UnreadableAttributesKeep), whatever the server's profile says.
	var got kmipkit.GetResponse
	err = client.SendWith(ctx, &kmipkit.GetRequest{
		UniqueIdentifier: kmipkit.TextID(key),
		KeyFormatType:    kmipkit.KeyFormatTypeRaw,
	}, &got, &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
	if err != nil {
		return err
	}
	defer got.Wipe()
	length := 0
	if got.Object != nil {
		bytes, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
		if err != nil {
			return err
		}
		length = len(bytes)
		bytes.Wipe()
	}
	fmt.Printf("  created a key of %d bits and read it back\n", 8*length)
	return nil
}

func main() {
	ctx := context.Background()
	all, err := servers()
	common.Exit(err)
	for _, s := range all {
		fmt.Printf("%s:\n", s.name)
		client, err := kmipkit.Connect(s.options)
		if err == nil {
			err = use(ctx, client)
			client.Close()
		}
		common.Exit(err)
	}
}
