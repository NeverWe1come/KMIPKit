# Every operation and its method

Part of the [Go guide](../go.md). One row per operation of KMIP: its
method, the specification's name, the KMIP versions that have it, and what
a request usually needs.

Every method is `client.Name(ctx, &kmipkit.NameRequest{...})` and returns
`(*kmipkit.NameResponse, error)`: *Create* is `client.Create(ctx,
&kmipkit.CreateRequest{...})`, which returns a `*kmipkit.CreateResponse`.
`Client`, `Pool` and `AsyncPool` have every one of them, with the same
signature; `go doc` shows them under `Client`
([how every call is shaped](../go.md#how-every-call-is-shaped)).

The fields of a request are those of the specification; `go doc` of each
request type says which fields KMIP requires and what each one is. The
compiler does not see a required field that was left out; the library
does, before sending: `client.Create(ctx, &kmipkit.CreateRequest{})`
returns `kmipkit: INVALID_ARGUMENT: ObjectType: is required`, which names
the field of the request.

An operation the connection's KMIP version does not have is refused before
anything is sent, with an `*Error` whose `NotInVersion` is true
([versioning.md](../versioning.md)). An operation the server does not have
is refused by the server (`StatusServer`, reason
`ResultReasonOperationNotSupported`).

This page is complete by construction: a test of the binding
(`TestDocumentationLists`) fails if a method is missing from it.

## Objects: create, store, fetch, retire

| Method | Operation | KMIP | Usually needs |
|---|---|---|---|
| `Create` | *Create* | all | `ObjectType`, `Attributes` ([keys](keys.md#the-life-of-a-key)) |
| `CreateKeyPair` | *Create Key Pair* | all | `CommonAttributes`, `PrivateKeyAttributes`, `PublicKeyAttributes` ([other kinds of key](keys.md#other-kinds-of-key)) |
| `Register` | *Register* | all | `ObjectType`, `Object`, `Attributes` ([storing a key](keys.md#storing-a-key-you-have-register)) |
| `Import` | *Import* | all | `UniqueIdentifier`, `ObjectType`, `Object` |
| `Export` | *Export* | all | `UniqueIdentifier` |
| `Get` | *Get* | all | `UniqueIdentifier`; `KeyFormatType`, `KeyWrappingSpecification` ([taking a key out](keys.md#taking-a-key-out-get-wrapped-or-in-the-clear)) |
| `Locate` | *Locate* | all | `Attributes`; `MaximumItems`, `OffsetItems` ([Locate](keys.md#finding-objects-locate)) |
| `Check` | *Check* | all | `UniqueIdentifier`; `CryptographicUsageMask`, `UsageLimitsCount`, `LeaseTime` |
| `Activate` | *Activate* | all | `UniqueIdentifier` |
| `Revoke` | *Revoke* | all | `UniqueIdentifier`, `RevocationReason` |
| `Deactivate` | *Deactivate* | 3.0 | `UniqueIdentifier` |
| `Destroy` | *Destroy* | all | `UniqueIdentifier` |
| `Obliterate` | *Obliterate* | 3.0 | `UniqueIdentifier` |
| `Archive` | *Archive* | all | `UniqueIdentifier` |
| `Recover` | *Recover* | all | `UniqueIdentifier` |
| `ReKey` | *Re-key* | all | `UniqueIdentifier`; `Offset` |
| `ReKeyKeyPair` | *Re-key Key Pair* | all | `PrivateKeyUniqueIdentifier` |
| `Certify` | *Certify* | all | `UniqueIdentifier` of a public key, or `CertificateRequestType` and `CertificateRequestValue` ([certificates](keys.md#certificates)) |
| `ReCertify` | *Re-certify* | all | `UniqueIdentifier` of a certificate |
| `DeriveKey` | *Derive Key* | all | `ObjectType`, `UniqueIdentifiers`, `DerivationMethod`, `DerivationParameters` |
| `CreateSplitKey` | *Create Split Key* | all | `ObjectType`, the split parameters |
| `JoinSplitKey` | *Join Split Key* | all | `ObjectType`, `UniqueIdentifiers` of the parts |
| `ObtainLease` | *Obtain Lease* | all | `UniqueIdentifier` |
| `GetUsageAllocation` | *Get Usage Allocation* | all | `UniqueIdentifier`, the count |
| `Validate` | *Validate* | all | the certificates to validate |
| `ReProvision` | *Re-Provision* | all | `UniqueIdentifier` |

```go
func retire(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	_, err := client.Revoke(ctx, &kmipkit.RevokeRequest{
		UniqueIdentifier: key,
		RevocationReason: kmipkit.RevocationReason{
			Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
			Message: "replaced", // optional: "" sends none
		}.Item(),
	})
	if err != nil {
		return err
	}
	_, err = client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: key})
	return err
}
```

## Attributes

| Method | Operation | KMIP | Usually needs |
|---|---|---|---|
| `GetAttributes` | *Get Attributes* | all | `UniqueIdentifier`; `AttributeReferences`, none for all ([attributes](keys.md#attributes)) |
| `GetAttributeList` | *Get Attribute List* | all | `UniqueIdentifier` |
| `AddAttribute` | *Add Attribute* | all | `UniqueIdentifier`, `NewAttribute` |
| `SetAttribute` | *Set Attribute* | all | `UniqueIdentifier`, `NewAttribute` |
| `ModifyAttribute` | *Modify Attribute* | all | `UniqueIdentifier`, `CurrentAttribute`, `NewAttribute` |
| `DeleteAttribute` | *Delete Attribute* | all | `UniqueIdentifier`, `CurrentAttribute` or `AttributeReference` |
| `AdjustAttribute` | *Adjust Attribute* | all | `UniqueIdentifier`, the attribute and the amount |

## Cryptography

| Method | Operation | KMIP | Usually needs |
|---|---|---|---|
| `Encrypt` | *Encrypt* | all | `UniqueIdentifier`, `Data`; `CryptographicParameters` ([encrypt and decrypt](cryptography.md#encrypt-and-decrypt)) |
| `Decrypt` | *Decrypt* | all | the same, `IVCounterNonce`, `AuthenticatedEncryptionTag` |
| `Sign` | *Sign* | all | `UniqueIdentifier`, `Data` or `DigestedData` ([sign and verify](cryptography.md#sign-and-verify)) |
| `SignatureVerify` | *Signature Verify* | all | `UniqueIdentifier`, `Data`, `SignatureData` |
| `MAC` | *MAC* | all | `UniqueIdentifier`, `Data` ([MAC, hash and random bytes](cryptography.md#mac-hash-and-random-bytes)) |
| `MACVerify` | *MAC Verify* | all | `UniqueIdentifier`, `Data`, `MACData` |
| `Hash` | *Hash* | all | `CryptographicParameters`, `Data` |
| `RNGRetrieve` | *RNG Retrieve* | all | `DataLength` |
| `RNGSeed` | *RNG Seed* | all | `Data` |
| `Encapsulate` | *Encapsulate* | 3.0 | `UniqueIdentifier` of a public key |
| `Decapsulate` | *Decapsulate* | 3.0 | `UniqueIdentifier` of the private key, `Data` |
| `PKCS11` | *PKCS#11* | all | the PKCS #11 function and its input |

## The server, sessions and asynchronous requests

| Method | Operation | KMIP | Usually needs |
|---|---|---|---|
| `DiscoverVersions` | *Discover Versions* | all | nothing; `Connect` sends it itself. `Versions()` reads its answer as `[]Version`, which print as `2.1` |
| `Query` | *Query* | all | `QueryFunctions` ([what the server supports](connecting.md#what-the-server-supports)) |
| `Ping` | *Ping* | 2.1, 3.0 | nothing |
| `Login` | *Login* | all | nothing; returns a `Ticket` ([another credential](connecting.md#a-user-name-and-password-or-another-credential)) |
| `Logout` | *Logout* | all | the ticket |
| `DelegatedLogin` | *Delegated Login* | all | the rights to delegate |
| `CreateUser` | *Create User* | 3.0 | the user's attributes |
| `CreateGroup` | *Create Group* | 3.0 | the group's attributes |
| `CreateCredential` | *Create Credential* | 3.0 | the credential's attributes |
| `SetDefaults` | *Set Defaults* | 2.1, 3.0 | the defaults |
| `SetConstraints` | *Set Constraints* | 2.1, 3.0 | the constraints |
| `GetConstraints` | *Get Constraints* | 2.1, 3.0 | nothing |
| `Poll` | *Poll* | all | `AsynchronousCorrelationValue` ([a server that answers later](batches.md#a-server-that-answers-later)) |
| `Cancel` | *Cancel* | all | `AsynchronousCorrelationValue` |
| `Process` | *Process* | 2.1, 3.0 | the correlation value |
| `QueryAsynchronousRequests` | *Query Asynchronous Requests* | 2.1, 3.0 | nothing |
| `Log` | *Log* | all | the text to log |
| `Interop` | *Interop* | all | the interop function and identifier (for conformance tests) |
| `SetEndpointRole` | *Set Endpoint Role* | all | `EndpointRole`; `client.Serve` sends it itself ([on the client's own connection](server-requests.md#on-the-clients-own-connection)) |

`go doc github.com/NeverWe1come/KMIPKit/bindings/go.LogoutRequest`
(and the same for every request) names the fields the rows above call "the
ticket", "the defaults" and so on.

## What only a server sends

*Put* and *Notify* go from the server to the client. A program receives
them with a `Handler` ([answering the server](server-requests.md)). The two
methods exist for a program that plays the server's part, as the tests of
the binding and of a listener do:

| Method | Operation | KMIP | Usually needs |
|---|---|---|---|
| `Put` | *Put* | all | `UniqueIdentifier`, `PutFunction`, `Object` |
| `Notify` | *Notify* | all | `UniqueIdentifier`, `Attributes` |

```go
func playTheServer(ctx context.Context, toTheClient *kmipkit.Client, key kmipkit.ID, object *kmipkit.Item) error {
	if _, err := toTheClient.Put(ctx, &kmipkit.PutRequest{
		UniqueIdentifier: key, PutFunction: kmipkit.PutFunctionNew, Object: object,
	}); err != nil {
		return err
	}
	_, err := toTheClient.Notify(ctx, &kmipkit.NotifyRequest{
		UniqueIdentifier: key,
		Attributes:       kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive)),
	})
	return err
}
```

## Not methods named after an operation

| | How |
|---|---|
| Several requests in one message | `kmipkit.NewBatch()`, `client.SendBatch` ([batches](batches.md)) |
| Any request, with the response to fill | `client.Send(ctx, request, response)` ([requests](requests.md#any-request-send)) |
| Any request with `CallOptions` (asynchronous indicator, vendor fields) | `client.SendWith(ctx, request, response, options)` ([more than the fields](requests.md#more-than-the-fields-calloptions)) |
| A response the library does not read into a struct | `client.SendRaw(ctx, request, options)`, `pool.SendRaw` and `pool.GoRaw` of an `AsyncPool` ([requests](requests.md#a-response-the-library-will-not-read)) |
| A check or a preview without sending | `client.ValidateRequest(request, options)`, `client.PreviewRequest(request, options)` ([diagnostics](diagnostics.md#checking-and-seeing-a-request-before-sending-it)) |
| The key of a managed object as bytes | `kmipkit.ObjectKeyBytes(object, client.Version())` ([keys](keys.md#getting-keys-in-and-out)) |
| An identifier inside an item, typed for the connection's version | `kmipkit.UniqueIdentifierItem(tag, text, client.Version())` ([items](requests.md#items-any-structure-of-kmip)) |
| Answering what a server sends | `client.Serve(handler)`, `kmipkit.Listen`, `kmipkit.Respond` ([answering the server](server-requests.md)) |
