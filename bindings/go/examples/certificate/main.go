// Have the server issue an X.509 certificate for a key pair it holds, and
// write it as PEM.
//
//	go run ./examples/certificate
//	KMIP_VENDOR=cosmian go run ./examples/certificate
//
// The first form is KMIP and nothing else. The second is for Cosmian KMS,
// which reads the subject only from a structure of its own
// (kmipkit.CosmianCertificateAttributes): it shows how a vendor's extension
// is used with the same functions as everything else.
package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"os"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
	"github.com/NeverWe1come/KMIPKit/bindings/go/examples/internal/common"
)

func forCosmian() bool { return os.Getenv("KMIP_VENDOR") == "cosmian" }

// cosmianSubject is the subject as Cosmian KMS 5.30.0 reads it: its
// Certificate Attributes structure, every field of it, the empty ones too.
// CosmianCertificateAttributes writes it, with the vendor's tag.
func cosmianSubject(commonName string) *kmipkit.Item {
	return kmipkit.CosmianCertificateAttributes{
		SubjectCN: commonName,
		SubjectO:  "Example",
		SubjectC:  "ES",
	}.Item()
}

// example gives the identifier of what was issued, even when it fails later.
func example(ctx context.Context, client *kmipkit.Client, privateKey, publicKey string) (string, error) {
	if err := common.Activate(ctx, client, privateKey); err != nil {
		return "", err
	}
	if err := common.Activate(ctx, client, publicKey); err != nil {
		return "", err
	}
	commonName := common.UniqueName("certificate")

	// Certify the public key. Without an issuer, the certificate is signed
	// with the private key of the same pair: self-signed.
	attributes := kmipkit.NewAttributes()
	if forCosmian() {
		// A vendor's attribute goes in the list as the item it is.
		attributes.Add(cosmianSubject(commonName))
	} else {
		// KMIP 2.x: the subject is one attribute per field.
		attributes.
			Add(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)).
			AddText(kmipkit.TagCertificateSubjectCN, commonName).
			AddText(kmipkit.TagCertificateSubjectO, "Example").
			AddText(kmipkit.TagCertificateSubjectC, "ES")
	}
	certified, err := client.Certify(ctx, &kmipkit.CertifyRequest{
		UniqueIdentifier: kmipkit.TextID(publicKey),
		Attributes:       attributes,
	})
	if err != nil {
		return "", err
	}
	certificate := certified.UniqueIdentifier.Text
	fmt.Printf("issued certificate %s\n", certificate)

	// A certificate is a managed object like a key: Get returns it, in DER.
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(certificate)})
	if err != nil {
		return certificate, err
	}
	if got.ObjectType != kmipkit.ObjectTypeCertificate {
		return certificate, fmt.Errorf("%s is not a certificate", certificate)
	}
	der, _ := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	return certificate, pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func withKeyPair(ctx context.Context, client *kmipkit.Client) error {
	pair, err := client.CreateKeyPair(ctx, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmRSA)).
			AddInteger(kmipkit.TagCryptographicLength, 2048),
		PrivateKeyAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskSign|kmipkit.CryptographicUsageMaskCertificateSign)),
		PublicKeyAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskVerify)),
	})
	if err != nil {
		return err
	}
	privateKey := pair.PrivateKeyUniqueIdentifier.Text
	publicKey := pair.PublicKeyUniqueIdentifier.Text
	certificate, err := example(ctx, client, privateKey, publicKey)
	common.Retire(ctx, client, certificate)
	common.Retire(ctx, client, privateKey)
	common.Retire(ctx, client, publicKey)
	return err
}

func main() {
	client, err := kmipkit.Connect(common.Options())
	if err == nil {
		err = withKeyPair(context.Background(), client)
		client.Close()
	}
	if err == nil {
		return
	}
	common.PrintError(err)
	if os.Getenv("KMIP_VENDOR") == "" {
		fmt.Fprintln(os.Stderr, "note: Cosmian KMS reads the subject from a structure of its own: "+
			"set KMIP_VENDOR=cosmian")
	}
	os.Exit(1)
}
