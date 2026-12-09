# Cryptography on the server

Part of the [Go guide](../go.md). A KMIP server does the cryptography with
keys it keeps: the program sends data and gets the result, and never holds
the key. The programs are
[`encrypt`](../../bindings/go/examples/encrypt/main.go) and
[`sign`](../../bindings/go/examples/sign/main.go).

Which algorithms, modes and paddings a server does is the server's to say,
and servers differ more here than anywhere else. The examples use what most
do: AES-GCM, RSA-PSS with SHA-256. The key must be *Active* and its usage
mask must allow the operation, or the server refuses with
`ResultReasonPermissionDenied`, `ResultReasonIncompatibleCryptographicUsageMask`
or a reason of its own.

Nothing here is done by Go's `crypto` packages: the bytes go to the server
and come back. Results that may be secret (a plaintext, random bytes) are a
`kmipkit.Secret`, which prints as `<redacted>` and is erased by `Wipe`
([secrets](safety.md#secrets)).

## Encrypt and decrypt

```go
func gcm() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES))
}

func roundTrip(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, plaintext, associated []byte) error {
	encrypted, err := client.Encrypt(ctx, &kmipkit.EncryptRequest{
		UniqueIdentifier:                      key,
		CryptographicParameters:               gcm(),
		Data:                                  kmipkit.DataBytes(plaintext),
		AuthenticatedEncryptionAdditionalData: associated,
	})
	if err != nil {
		return err
	}
	// Three things come back, and all three are needed to decrypt: store
	// them together. None of them is secret.
	decrypted, err := client.Decrypt(ctx, &kmipkit.DecryptRequest{
		UniqueIdentifier:                      key,
		CryptographicParameters:               gcm(),
		Data:                                  kmipkit.DataBytes(encrypted.Data),
		IvCounterNonce:                        encrypted.IvCounterNonce,
		AuthenticatedEncryptionTag:            encrypted.AuthenticatedEncryptionTag,
		AuthenticatedEncryptionAdditionalData: associated,
	})
	if err != nil {
		return err // other additional data, or a changed byte: refused
	}
	defer decrypted.Wipe()
	if !bytes.Equal(decrypted.Data, plaintext) {
		return errors.New("the server did not return the plaintext")
	}
	return nil
}
```

The server chose the IV and returned it. A program that must choose it
gives `IvCounterNonce` to *Encrypt*; most servers refuse a GCM IV of the
wrong length. With no `CryptographicParameters`, the server uses those
the key was created with, if it has any. `examples/encrypt` does the
same, and then shows that decrypting with other additional data is
refused: an `*Error` of the kind `StatusServer`, whose text is the
server's.

## Sign and verify

```go
func pss() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagPaddingMethod, kmipkit.PaddingMethodPSS),
		kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, kmipkit.HashingAlgorithmSHA256),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmRSA))
}

func signAndVerify(ctx context.Context, client *kmipkit.Client, private, public kmipkit.ID, document []byte) (bool, error) {
	signed, err := client.Sign(ctx, &kmipkit.SignRequest{
		UniqueIdentifier:        private,
		CryptographicParameters: pss(),
		Data:                    kmipkit.DataBytes(document),
	})
	if err != nil {
		return false, err
	}
	verified, err := client.SignatureVerify(ctx, &kmipkit.SignatureVerifyRequest{
		UniqueIdentifier:        public,
		CryptographicParameters: pss(),
		Data:                    kmipkit.DataBytes(document),
		SignatureData:           signed.SignatureData,
	})
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}
```

A signature that does not match is not an error: the server answers, and
`ValidityIndicator` says `ValidityIndicatorInvalid`. The key pair is the
one [created with *Create Key Pair*](keys.md#other-kinds-of-key): the
private key needs `CryptographicUsageMaskSign`, the public key
`CryptographicUsageMaskVerify`. The public key can also be fetched with
*Get* and used with `crypto/rsa` locally.

`DigestedData` instead of `Data` signs a digest the program computed.

## MAC, hash and random bytes

```go
func macHashRandom(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, message []byte) error {
	// A message authentication code, and its check.
	mac, err := client.Mac(ctx, &kmipkit.MacRequest{UniqueIdentifier: key, Data: kmipkit.DataBytes(message)})
	if err != nil {
		return err
	}
	checked, err := client.MacVerify(ctx, &kmipkit.MacVerifyRequest{
		UniqueIdentifier: key, Data: kmipkit.DataBytes(message), MacData: mac.MacData})
	if err != nil {
		return err
	}
	fmt.Println("authentic:", checked.ValidityIndicator == kmipkit.ValidityIndicatorValid)

	// A digest: no key, the algorithm in the parameters.
	digest, err := client.Hash(ctx, &kmipkit.HashRequest{
		CryptographicParameters: kmipkit.Structure(kmipkit.TagCryptographicParameters,
			kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, kmipkit.HashingAlgorithmSHA256)),
		Data: kmipkit.DataBytes(message),
	})
	if err != nil {
		return err
	}
	fmt.Println("digest:", len(digest.Data), "bytes")

	// Random bytes from the server's generator.
	random, err := client.RngRetrieve(ctx, &kmipkit.RngRetrieveRequest{DataLength: 32})
	if err != nil {
		return err
	}
	defer random.Wipe()
	fmt.Println("random:", len(random.Data), "bytes")
	return nil
}
```

The key of a MAC is one created for it (`CryptographicAlgorithmHMACSHA256`
and the usage mask bits `CryptographicUsageMaskMACGenerate` and
`CryptographicUsageMaskMACVerify`). *RNG Seed* gives the server's generator
entropy. KMIP 3.0 adds key encapsulation: `client.Encapsulate` with a
public key, and `client.Decapsulate` with the private one.

## Data in several requests

Data that does not fit in one message, or that arrives in parts, is sent in
several requests that the server joins. The first says so; each answer
carries a *Correlation Value* that the next request gives back:

```go
func encryptInParts(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, parts [][]byte) ([]byte, error) {
	var ciphertext []byte
	var correlation []byte
	for n, part := range parts {
		first, last := n == 0, n == len(parts)-1
		request := &kmipkit.EncryptRequest{
			UniqueIdentifier: key,
			Data:             kmipkit.DataBytes(part),
			CorrelationValue: correlation,
		}
		if first {
			request.InitIndicator = &first
		}
		if last {
			request.FinalIndicator = &last
		}
		answer, err := client.Encrypt(ctx, request)
		if err != nil {
			return nil, err
		}
		ciphertext = append(ciphertext, answer.Data...)
		correlation = answer.CorrelationValue
	}
	return ciphertext, nil
}
```

Each response has the ciphertext of what the server could process so far.
`DecryptRequest`, `SignRequest`, `SignatureVerifyRequest`, `MacRequest`,
`MacVerifyRequest` and `HashRequest` have the same three fields. Not every
server streams; a *Query* with `QueryFunctionQueryCapabilities` is where a
server says whether it does. The largest message the library reads is a
setting, 16 MiB by default
([`MaxMessageSize`](settings.md#what-is-accepted)).

## What comes out of an operation going into the next

In a [batch](batches.md), the data of a request can be the result of an
earlier one without the program seeing it: `kmipkit.DataOutputOf(...)` and
`kmipkit.DataIndex(n)` in place of `DataBytes`, as `PlaceholderID` and
`IndexID` are for identifiers. `DataOutputOf` takes a `kmipkit.Data`
(`DataEncrypt`, `DataDecrypt`, `DataHash`...): which output of the earlier
request.
