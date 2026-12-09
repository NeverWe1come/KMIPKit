package kmipkit_test

// The examples of the package's documentation (go doc, pkg.go.dev). Those
// with an Output comment need no server and run with the tests; the others
// are compiled only, since they need a KMIP server.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

// Connect, create a key, and close. Every value left at zero in Options is
// the library's default.
func ExampleConnect() {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	created, err := client.Create(context.Background(), &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256),
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("created", created.UniqueIdentifier)
}

// Encrypt with a key that stays on the server. The response's Data is
// the ciphertext; with GCM, the IV and the tag come back too.
func ExampleClient_Encrypt() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	encrypted, err := client.Encrypt(context.Background(), &kmipkit.EncryptRequest{
		UniqueIdentifier: kmipkit.TextID("a-key-id"),
		CryptographicParameters: kmipkit.CryptographicParameters{
			BlockCipherMode:        kmipkit.BlockCipherModeGCM,
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		}.Item(),
		Data: kmipkit.DataBytes([]byte("the invoice of March")),
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(encrypted.Data), len(encrypted.IVCounterNonce), len(encrypted.AuthenticatedEncryptionTag))
}

// A pool lends connections to goroutines; its methods named after
// operations take one for the call. Acquire lends one for several calls,
// given back by Close.
func ExampleNewPool() {
	pool, err := kmipkit.NewPool(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"}, 4)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	var wg sync.WaitGroup
	for _, id := range []string{"key-1", "key-2", "key-3"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := pool.Get(context.Background(), &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}); err != nil {
				log.Print(err)
			}
		}()
	}
	wg.Wait()
}

// The context of a call is looked at before the request is sent; a
// request being sent on a Client is bounded by Options.Timeout, not by the
// context.
func ExampleClient_Send() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", Timeout: 10 * time.Second})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var response kmipkit.GetResponse
	err = client.Send(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key-id")}, &response)
	if errors.Is(err, context.DeadlineExceeded) {
		log.Print("the minute was over before the request was sent")
	}
}

// Several requests in one message. The second acts on the object the first
// created: the ID Placeholder.
func ExampleBatch() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	batch := kmipkit.NewBatch()
	var created kmipkit.CreateResponse
	create := batch.Add(&kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256),
	}, &created)
	activate := batch.Add(&kmipkit.ActivateRequest{
		UniqueIdentifier: kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder),
	}, nil)
	results, err := client.SendBatch(context.Background(), batch)
	if err != nil {
		log.Fatal(err)
	}
	if err := errors.Join(results.Err(create), results.Err(activate)); err != nil {
		log.Fatal(err)
	}
	fmt.Println("created and activated", created.UniqueIdentifier)
}

// errors.Is asks for a kind of failure; errors.As gives the details.
func ExampleError() {
	var err error = &kmipkit.Error{
		Kind:         kmipkit.StatusServer,
		Message:      "the server answered Operation Failed (Item Not Found): no object key-1",
		ResultReason: kmipkit.ResultReasonItemNotFound,
	}
	err = fmt.Errorf("reading the key: %w", err)

	var failure *kmipkit.Error
	if errors.Is(err, kmipkit.StatusServer) && errors.As(err, &failure) {
		fmt.Println(failure.Kind.String(), failure.ResultReason)
	}
	fmt.Println(err)
	// Output:
	// SERVER Item Not Found
	// reading the key: kmipkit: SERVER: the server answered Operation Failed (Item Not Found): no object key-1
}

// A Secret prints as <redacted> with every verb, and encodes so in JSON.
func ExampleSecret() {
	key := kmipkit.Secret{0x2b, 0x7e, 0x15, 0x16}
	fmt.Printf("%v %x %q\n", key, key, key)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false) // < and > as they are, not <
	_ = encoder.Encode(struct{ Key kmipkit.Secret }{key})
	fmt.Println(len(key), []byte(key)[0])
	key.Wipe()
	fmt.Println([]byte(key))
	// Output:
	// <redacted> <redacted> <redacted>
	// {"Key":"<redacted>"}
	// 4 43
	// [0 0 0 0]
}

// A password of Options is a SecretText: printing the options does not
// show it.
func ExampleSecretText() {
	options := kmipkit.Options{Host: "kms.example.com", Username: "backup", Password: "s3cret"}
	fmt.Printf("%v | %s\n", options.Password, string(options.Password))
	// Output:
	// <redacted> | s3cret
}

// Any structure of KMIP is an Item. It prints as the library describes it:
// names instead of numbers, and never the bytes of a key.
func ExampleStructure() {
	parameters := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagTagLength, 16))
	fmt.Println(parameters)

	key := kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte{1, 2, 3, 4})
	fmt.Println(key)
	// Output:
	// CryptographicParameters
	//   BlockCipherMode: GCM
	//   CryptographicAlgorithm: AES
	//   TagLength: 16
	// KeyMaterial: (4 bytes, hidden)
}

// A structure of KMIP with named fields: what is set is written, in the
// order of the specification.
func ExampleCryptographicParameters() {
	tagLength := int32(16)
	parameters := kmipkit.CryptographicParameters{
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		TagLength:              &tagLength,
	}.Item()
	fmt.Println(parameters)
	// Output:
	// CryptographicParameters
	//   BlockCipherMode: GCM
	//   CryptographicAlgorithm: AES
	//   TagLength: 16
}

// The object Register takes for a key the program has.
func ExampleSymmetricKey() {
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            make(kmipkit.Secret, 32),
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    256,
	}}.Item()
	fmt.Println(key)
	// Output:
	// SymmetricKey
	//   KeyBlock
	//     KeyFormatType: Raw
	//     KeyValue
	//       KeyMaterial: (32 bytes, hidden)
	//     CryptographicAlgorithm: AES
	//     CryptographicLength: 256
}

// Cosmian KMS reads the subject of Certify from a structure of its own,
// with every field.
func ExampleCosmianCertificateAttributes() {
	subject := kmipkit.CosmianCertificateAttributes{SubjectCN: "backup-signer", SubjectC: "ES"}.Item()
	fmt.Println(len(subject.Items), subject.Child(kmipkit.TagCertificateSubjectCN).Text)
	// Output:
	// 24 backup-signer
}

// A version prints as people write it.
func ExampleVersion_String() {
	fmt.Println(kmipkit.Version21, kmipkit.Version(0x0104))
	// Output:
	// 2.1 1.4
}

// An item in JSON, as the KMIP profiles write it.
func ExampleEncode() {
	item := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM))
	text, err := kmipkit.Encode(item, kmipkit.EncodingJSON)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(text))
	back, err := kmipkit.Decode(kmipkit.EncodingJSON, text)
	if err != nil {
		log.Fatal(err)
	}
	mode, _ := back.Child(kmipkit.TagBlockCipherMode).AsEnumeration()
	fmt.Println(kmipkit.BlockCipherMode(mode))
	// Output:
	// {"tag":"CryptographicParameters","value":[{"tag":"BlockCipherMode","type":"Enumeration","value":"GCM"}]}
	// GCM
}

// Tags, enumeration values and masks print as the specification names
// them.
func ExampleTag() {
	fmt.Println(kmipkit.TagCryptographicLength)
	fmt.Println(kmipkit.ObjectTypeSymmetricKey)
	fmt.Println(kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt)
	fmt.Println(kmipkit.TagRotateName.InVersion(kmipkit.Version20), kmipkit.TagRotateName.InVersion(kmipkit.Version21))
	// Output:
	// Cryptographic Length
	// Symmetric Key
	// Encrypt | Decrypt
	// false true
}
