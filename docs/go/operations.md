# Every operation and its method

Part of the [Go guide](../go.md). One row per operation of KMIP: its
method, the specification's name, the KMIP versions that have it, and what
a request usually needs.

Every method is `client.Name(ctx, &kmipkit.NameRequest{...})` and returns
`(*kmipkit.NameResponse, error)`: *Create* is `client.Create(ctx,
&kmipkit.CreateRequest{...})`, which returns a `*kmipkit.CreateResponse`.
`Client`, `Pool` and `AsyncPool` have every one of them, with the same
signature; `go doc` shows them under `Client`
([how calls work](../go.md#how-calls-work)).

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

The 24 requests programs write most also have a
[shortcut](shortcuts.md), the Rust client's call in Go: a constructor of
the request with options, `client.Revoke(ctx, kmipkit.NewRevokeRequest(key,
reason))`, and for *Create* two methods that send at once,
`client.CreateAESKey(ctx, 256, ...)` and `client.CreateSymmetricKey(...)`.
The column *Shortcut* names them; an operation without one is written with
the request form.

This page is complete by construction: a test of the binding
(`TestDocumentationLists`) fails if a method is missing from it.

## Objects: create, store, fetch, retire

| Method | Operation | KMIP | Shortcut | Usually needs |
|---|---|---|---|---|
| `Create` | *Create* | all | `NewCreateRequest`, `NewSymmetricKeyRequest`, `NewAESKeyRequest`; `CreateSymmetricKey`, `CreateAESKey` | `ObjectType`, `Attributes` ([keys](keys.md#the-life-of-a-key)) |
| `CreateKeyPair` | *Create Key Pair* | all | `NewCreateKeyPairRequest` | `CommonAttributes`, `PrivateKeyAttributes`, `PublicKeyAttributes` ([other key types](keys.md#other-key-types)) |
| `Register` | *Register* | all | `NewRegisterRequest` | `ObjectType`, `Object`, `Attributes` ([storing a key](keys.md#storing-a-key-you-have-register)) |
| `Import` | *Import* | all |  | `UniqueIdentifier`, `ObjectType`, `Object` |
| `Export` | *Export* | all |  | `UniqueIdentifier` |
| `Get` | *Get* | all | `NewGetRequest` | `UniqueIdentifier`; `KeyFormatType`, `KeyWrappingSpecification` ([taking a key out](keys.md#taking-a-key-out-get-wrapped-or-in-the-clear)) |
| `Locate` | *Locate* | all | `NewLocateRequest` | `Attributes`; `MaximumItems`, `OffsetItems` ([Locate](keys.md#finding-objects-locate)) |
| `Check` | *Check* | all |  | `UniqueIdentifier`; `CryptographicUsageMask`, `UsageLimitsCount`, `LeaseTime` |
| `Activate` | *Activate* | all | `NewActivateRequest` | `UniqueIdentifier` |
| `Revoke` | *Revoke* | all | `NewRevokeRequest` | `UniqueIdentifier`, `RevocationReason` |
| `Deactivate` | *Deactivate* | 3.0 |  | `UniqueIdentifier` |
| `Destroy` | *Destroy* | all | `NewDestroyRequest` | `UniqueIdentifier` |
| `Obliterate` | *Obliterate* | 3.0 |  | `UniqueIdentifier` |
| `Archive` | *Archive* | all |  | `UniqueIdentifier` |
| `Recover` | *Recover* | all |  | `UniqueIdentifier` |
| `ReKey` | *Re-key* | all | `NewReKeyRequest` | `UniqueIdentifier`; `Offset` |
| `ReKeyKeyPair` | *Re-key Key Pair* | all | `NewReKeyKeyPairRequest` | `PrivateKeyUniqueIdentifier` |
| `Certify` | *Certify* | all | `NewCertifyRequest` | `UniqueIdentifier` of a public key, or `CertificateRequestType` and `CertificateRequestValue` ([certificates](keys.md#certificates)) |
| `ReCertify` | *Re-certify* | all |  | `UniqueIdentifier` of a certificate |
| `DeriveKey` | *Derive Key* | all |  | `ObjectType`, `UniqueIdentifiers`, `DerivationMethod`, `DerivationParameters` |
| `CreateSplitKey` | *Create Split Key* | all |  | `ObjectType`, the split parameters |
| `JoinSplitKey` | *Join Split Key* | all |  | `ObjectType`, `UniqueIdentifiers` of the parts |
| `ObtainLease` | *Obtain Lease* | all |  | `UniqueIdentifier` |
| `GetUsageAllocation` | *Get Usage Allocation* | all |  | `UniqueIdentifier`, the count |
| `Validate` | *Validate* | all |  | the certificates to validate |
| `ReProvision` | *Re-Provision* | all |  | `UniqueIdentifier` |

```go
func retire(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
		Message: "replaced", // optional: "" sends none
	}.Item()
	// Revoke only if the key is Active, then Destroy: what KMIP allows in
	// every state (client.Revoke and client.Destroy send one each).
	_, err := client.Retire(ctx, key, reason)
	return err
}
```

## Attributes

| Method | Operation | KMIP | Shortcut | Usually needs |
|---|---|---|---|---|
| `GetAttributes` | *Get Attributes* | all | `NewGetAttributesRequest` | `UniqueIdentifier`; `AttributeReferences`, none for all ([attributes](keys.md#attributes)) |
| `GetAttributeList` | *Get Attribute List* | all |  | `UniqueIdentifier` |
| `AddAttribute` | *Add Attribute* | all | `NewAddAttributeRequest` | `UniqueIdentifier`, `NewAttribute` |
| `SetAttribute` | *Set Attribute* | all | `NewSetAttributeRequest` | `UniqueIdentifier`, `NewAttribute` |
| `ModifyAttribute` | *Modify Attribute* | all | `NewModifyAttributeRequest` | `UniqueIdentifier`, `CurrentAttribute`, `NewAttribute` |
| `DeleteAttribute` | *Delete Attribute* | all | `NewDeleteAttributeRequest` | `UniqueIdentifier`, `CurrentAttribute` or `AttributeReference` |
| `AdjustAttribute` | *Adjust Attribute* | all |  | `UniqueIdentifier`, the attribute and the amount |

## Cryptography

| Method | Operation | KMIP | Shortcut | Usually needs |
|---|---|---|---|---|
| `Encrypt` | *Encrypt* | all | `NewEncryptRequest` | `UniqueIdentifier`, `Data`; `CryptographicParameters` ([encrypt and decrypt](cryptography.md#encrypt-and-decrypt)) |
| `Decrypt` | *Decrypt* | all | `NewDecryptRequest` | the same, `IVCounterNonce`, `AuthenticatedEncryptionTag` |
| `Sign` | *Sign* | all | `NewSignRequest` | `UniqueIdentifier`, `Data` or `DigestedData` ([sign and verify](cryptography.md#sign-and-verify)) |
| `SignatureVerify` | *Signature Verify* | all | `NewSignatureVerifyRequest` | `UniqueIdentifier`, `Data`, `SignatureData` |
| `MAC` | *MAC* | all | `NewMACRequest` | `UniqueIdentifier`, `Data` ([MAC, hash and random bytes](cryptography.md#mac-hash-and-random-bytes)) |
| `MACVerify` | *MAC Verify* | all | `NewMACVerifyRequest` | `UniqueIdentifier`, `Data`, `MACData` |
| `Hash` | *Hash* | all |  | `CryptographicParameters`, `Data` |
| `RNGRetrieve` | *RNG Retrieve* | all |  | `DataLength` |
| `RNGSeed` | *RNG Seed* | all |  | `Data` |
| `Encapsulate` | *Encapsulate* | 3.0 |  | `UniqueIdentifier` of a public key |
| `Decapsulate` | *Decapsulate* | 3.0 |  | `UniqueIdentifier` of the private key, `Data` |
| `PKCS11` | *PKCS#11* | all |  | the PKCS #11 function and its input |

## The server, sessions and asynchronous requests

| Method | Operation | KMIP | Shortcut | Usually needs |
|---|---|---|---|---|
| `DiscoverVersions` | *Discover Versions* | all |  | nothing; `Connect` sends it itself. `Versions()` reads its answer as `[]Version`, which print as `2.1` |
| `Query` | *Query* | all |  | `QueryFunctions` ([what the server supports](connecting.md#what-the-server-supports)) |
| `Ping` | *Ping* | 2.1, 3.0 |  | nothing |
| `Login` | *Login* | all |  | nothing; returns a `Ticket` ([another credential](connecting.md#user-names-passwords-and-other-credentials)) |
| `Logout` | *Logout* | all |  | the ticket |
| `DelegatedLogin` | *Delegated Login* | all |  | the rights to delegate |
| `CreateUser` | *Create User* | 3.0 |  | the user's attributes |
| `CreateGroup` | *Create Group* | 3.0 |  | the group's attributes |
| `CreateCredential` | *Create Credential* | 3.0 |  | the credential's attributes |
| `SetDefaults` | *Set Defaults* | 2.1, 3.0 |  | the defaults |
| `SetConstraints` | *Set Constraints* | 2.1, 3.0 |  | the constraints |
| `GetConstraints` | *Get Constraints* | 2.1, 3.0 |  | nothing |
| `Poll` | *Poll* | all |  | `AsynchronousCorrelationValue` ([asynchronous operations](batches.md#asynchronous-operations)) |
| `Cancel` | *Cancel* | all |  | `AsynchronousCorrelationValue` |
| `Process` | *Process* | 2.1, 3.0 |  | the correlation value |
| `QueryAsynchronousRequests` | *Query Asynchronous Requests* | 2.1, 3.0 |  | nothing |
| `Log` | *Log* | all |  | the text to log |
| `Interop` | *Interop* | all |  | the interop function and identifier (for conformance tests) |
| `SetEndpointRole` | *Set Endpoint Role* | all |  | `EndpointRole`; `client.Serve` sends it itself ([answering on the client's connection](server-requests.md#answering-on-the-clients-connection)) |

`go doc github.com/NeverWe1come/KMIPKit/bindings/go.LogoutRequest`
(and the same for every request) names the fields the rows above call "the
ticket", "the defaults" and so on.

## What only a server sends

*Put* and *Notify* go from the server to the client. A program receives
them with a `Handler` ([answering the server](server-requests.md)). The two
methods exist for a program that plays the server's part, as the tests of
the binding and of a listener do:

| Method | Operation | KMIP | Shortcut | Usually needs |
|---|---|---|---|---|
| `Put` | *Put* | all |  | `UniqueIdentifier`, `PutFunction`, `Object` |
| `Notify` | *Notify* | all |  | `UniqueIdentifier`, `Attributes` |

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
| Taking an object out of use whatever its state | `client.Retire(ctx, id, reason)`: *Get Attributes*, *Revoke* if Active, *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#the-two-forms)) |
| Any request, with the response to fill | `client.Send(ctx, request, response)` ([requests](requests.md#sending-any-request-send)) |
| Any request with `CallOptions` (asynchronous indicator, vendor fields) | `client.SendWith(ctx, request, response, options)` ([more than the fields](requests.md#more-than-the-fields-calloptions)) |
| A response the library does not read into a struct | `client.SendRaw(ctx, request, options)`, `pool.SendRaw` and `pool.GoRaw` of an `AsyncPool` ([requests](requests.md#payloads-the-library-does-not-read)) |
| A check or a preview without sending | `client.ValidateRequest(request, options)`, `client.PreviewRequest(request, options)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| The key of a managed object as bytes | `kmipkit.ObjectKeyBytes(object, client.Version())` ([keys](keys.md#importing-and-exporting-keys)) |
| An identifier inside an item, typed for the connection's version | `kmipkit.UniqueIdentifierItem(tag, text, client.Version())` ([items](requests.md#items-any-structure-of-kmip)) |
| Answering what a server sends | `client.Serve(handler)`, `kmipkit.Listen`, `kmipkit.Respond` ([answering the server](server-requests.md)) |
