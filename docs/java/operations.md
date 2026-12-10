# Every operation and its method

Part of the [Java guide](../java.md). One line per operation of KMIP, with
the fields it usually needs; the comment names the operation and, in
parentheses, the KMIP versions that have it when they are not all three.

Every method is `client.name(new NameRequest()...)` and returns the record
`NameResponse`: *Create* is `client.create(new CreateRequest())`, which
returns a `CreateResponse`. The methods are those of the interface
`Operations`, which `Client` implements. `AsyncPool` has the same methods
(the interface `AsyncOperations`), each returning a `CompletableFuture` of
the same record ([the asynchronous pool](concurrency.md#without-blocking-the-asynchronous-pool)).

This page is the request form, which every operation has. Twenty-two of
the operations also start with a [shortcut](shortcuts.md), named as the
Rust client's call, that builds the same request from what it always
needs: *Create* (`client.create(objectType)`,
`client.createSymmetricKey(algorithm, length)`,
`client.createAesKey(length)`), *Create Key Pair*
(`client.createKeyPair(algorithm, length)`), *Register*
(`client.register(object)`), *Locate* (`client.locate()`), *Get*,
*Get Attributes*, *Activate*, *Destroy*, *Re-key*, *Re-key Key Pair* and
*Certify* (`client.get(key)`...), *Revoke* (`client.revoke(key, reason)`),
*Add Attribute*, *Set Attribute* and *Modify Attribute*
(`client.addAttribute(key, attribute)`...), *Delete Attribute*
(`client.deleteAttribute(key, tag)`), *Encrypt*, *Decrypt*, *Sign* and
*MAC* (`client.encrypt(key, data)`...), *Signature Verify* and *MAC Verify*
(`client.signatureVerify(key, data, signature)`...). The others have the
request form only.

The setters of a request are the fields of the specification; the Javadoc
of each request class says which fields KMIP requires and what each one
is. The compiler does not see a required field that was left out; the
library does, before sending: `client.create(new CreateRequest())` throws a
`KmipException` of the kind `INVALID_ARGUMENT` that says
`objectType: is required`, the name of the setter that was not called.

An operation the connection's KMIP version does not have is refused before
anything is sent, with a `KmipException` whose `isNotInVersion()` is true
([versioning.md](../versioning.md)). An operation the server does not have
is refused by the server (kind `SERVER`, reason *Operation Not Supported*).

This page is complete by construction: a test of the binding
(`GuideTest`) fails if a method of `Operations` is missing from it, and
compiles every block of it.

In the fragments, `key`, `privateKey`, `publicKey` and `certificate` are
identifiers (`String`), `data` and `signature` are `byte[]`, and `client` is
a connected `Client`, as in the [rest of the guide](../java.md#how-calls-work).

## Objects: create, store, fetch, retire

```java
Attributes aes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256);
Attributes rsa = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048);
Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);

Item object = client.get(new GetRequest().uniqueIdentifier(key)).object();      // Get
client.create(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(aes));   // Create
client.createKeyPair(new CreateKeyPairRequest().commonAttributes(rsa));         // Create Key Pair
client.register(new RegisterRequest().objectType(ObjectType.SYMMETRIC_KEY).object(object)); // Register
client.import_(new ImportRequest()                                              // Import
    .uniqueIdentifier(key).objectType(ObjectType.SYMMETRIC_KEY).object(object));
client.export(new ExportRequest().uniqueIdentifier(key));                       // Export
client.locate(new LocateRequest().attributes(new Attributes().addName("backups")));        // Locate
client.check(new CheckRequest().uniqueIdentifier(key));                         // Check
client.activate(new ActivateRequest().uniqueIdentifier(key));                   // Activate
client.revoke(new RevokeRequest().uniqueIdentifier(key).revocationReason(reason));          // Revoke
client.deactivate(new DeactivateRequest().uniqueIdentifier(key));               // Deactivate (3.0)
client.destroy(new DestroyRequest().uniqueIdentifier(key));                     // Destroy
client.obliterate(new ObliterateRequest().uniqueIdentifier(key));               // Obliterate (3.0)
client.archive(new ArchiveRequest().uniqueIdentifier(key));                     // Archive
client.recover(new RecoverRequest().uniqueIdentifier(key));                     // Recover
client.obtainLease(new ObtainLeaseRequest().uniqueIdentifier(key));             // Obtain Lease
client.getUsageAllocation(new GetUsageAllocationRequest()                       // Get Usage Allocation
    .uniqueIdentifier(key).usageLimitsCount(1000));
client.reKey(new ReKeyRequest().uniqueIdentifier(key));                         // Re-key
client.reKeyKeyPair(new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(privateKey));     // Re-key Key Pair
client.deriveKey(new DeriveKeyRequest()                                         // Derive Key
    .objectType(ObjectType.SYMMETRIC_KEY)
    .uniqueIdentifiers(List.of(Id.of(key)))
    .derivationMethod(DerivationMethod.HMAC)
    .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS))
    .attributes(aes));
client.createSplitKey(new CreateSplitKeyRequest()                               // Create Split Key: 5 parts, any 3 rebuild it
    .objectType(ObjectType.SYMMETRIC_KEY)
    .splitKeyParts(5).splitKeyThreshold(3).splitKeyMethod(SplitKeyMethod.XOR)
    .attributes(aes));
client.joinSplitKey(new JoinSplitKeyRequest()                                   // Join Split Key
    .objectType(ObjectType.SYMMETRIC_KEY).uniqueIdentifiers(List.of(Id.of(key))));
client.certify(new CertifyRequest().uniqueIdentifier(publicKey));               // Certify
client.reCertify(new ReCertifyRequest().uniqueIdentifier(certificate));         // Re-certify
client.validate(new ValidateRequest().uniqueIdentifiers(List.of(Id.of(certificate))));     // Validate
client.reProvision(new ReProvisionRequest());                                   // Re-Provision
client.createUser(new CreateUserRequest().attributes(new Attributes().addName("ana")));    // Create User (3.0)
client.createGroup(new CreateGroupRequest().attributes(new Attributes().addName("ops")));  // Create Group (3.0)
client.createCredential(new CreateCredentialRequest()                           // Create Credential (3.0)
    .credentialType(CredentialType.USERNAME_AND_PASSWORD)
    .credential(Item.structure(Tag.CREDENTIAL_VALUE,
        Item.text(Tag.USERNAME, "ana"), Item.text(Tag.PASSWORD, "the password"))));
```

Guides: [keys, certificates and attributes](keys.md);
[importing and exporting keys](keys.md#importing-and-exporting-keys) for *Register*,
*Export* and *Import*.

## Attributes

```java
client.getAttributes(new GetAttributesRequest().uniqueIdentifier(key));         // Get Attributes
client.getAttributeList(new GetAttributeListRequest().uniqueIdentifier(key));   // Get Attribute List
client.addAttribute(new AddAttributeRequest()                                   // Add Attribute
    .uniqueIdentifier(key).newAttribute(Item.text(Tag.COMMENT, "first")));
client.setAttribute(new SetAttributeRequest()                                   // Set Attribute
    .uniqueIdentifier(key).newAttribute(Item.text(Tag.COMMENT, "only")));
client.modifyAttribute(new ModifyAttributeRequest()                             // Modify Attribute
    .uniqueIdentifier(key).newAttribute(Item.text(Tag.COMMENT, "other")));
client.deleteAttribute(new DeleteAttributeRequest()                             // Delete Attribute
    .uniqueIdentifier(key).attributeReference(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.COMMENT)));
client.adjustAttribute(new AdjustAttributeRequest()                             // Adjust Attribute
    .uniqueIdentifier(key)
    .attributeReference(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.ROTATE_GENERATION))
    .adjustmentType(AdjustmentType.INCREMENT));
```

Guide: [attributes](keys.md#attributes).

## Cryptography

```java
Item parameters = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item();

client.encrypt(new EncryptRequest().uniqueIdentifier(key).data(data));          // Encrypt
client.decrypt(new DecryptRequest().uniqueIdentifier(key).data(data));          // Decrypt
client.sign(new SignRequest().uniqueIdentifier(privateKey).data(data));         // Sign
client.signatureVerify(new SignatureVerifyRequest()                             // Signature Verify
    .uniqueIdentifier(publicKey).data(data).signatureData(signature));
client.mac(new MacRequest().uniqueIdentifier(key).data(data));                  // MAC
client.macVerify(new MacVerifyRequest().uniqueIdentifier(key).data(data).macData(signature));  // MAC Verify
client.hash(new HashRequest().cryptographicParameters(parameters).data(data));  // Hash
client.rngRetrieve(new RngRetrieveRequest().dataLength(32));                    // RNG Retrieve
client.rngSeed(new RngSeedRequest().data(data));                                // RNG Seed
client.encapsulate(new EncapsulateRequest().uniqueIdentifier(publicKey));       // Encapsulate (3.0)
client.decapsulate(new DecapsulateRequest().uniqueIdentifier(privateKey).data(data));         // Decapsulate (3.0)
```

Guide: [cryptography on the server](cryptography.md).

## The server, sessions and asynchronous requests

```java
byte[] correlation = new byte[8];          // what a PENDING error gave: error.correlationValue()
Item ticket = client.login(new LoginRequest()).ticket();                        // Login

client.discoverVersions(new DiscoverVersionsRequest());                         // Discover Versions (ProtocolVersion reads the answer)
client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));  // Query
client.ping(new PingRequest());                                                 // Ping (2.1, 3.0)
client.log(new LogRequest().logMessage("a message for the server's log"));      // Log
client.delegatedLogin(new DelegatedLoginRequest().rights(Item.structure(Tag.RIGHTS)));     // Delegated Login
client.logout(new LogoutRequest().ticket(ticket));                              // Logout
client.setDefaults(new SetDefaultsRequest());                                   // Set Defaults (2.1, 3.0)
client.setConstraints(new SetConstraintsRequest());                             // Set Constraints (2.1, 3.0)
client.getConstraints(new GetConstraintsRequest());                             // Get Constraints (2.1, 3.0)
client.poll(new PollRequest().asynchronousCorrelationValue(correlation));       // Poll
client.cancel(new CancelRequest().asynchronousCorrelationValue(correlation));   // Cancel
client.process(new ProcessRequest().asynchronousCorrelationValue(correlation)); // Process (2.1, 3.0)
client.queryAsynchronousRequests(new QueryAsynchronousRequestsRequest());       // Query Asynchronous Requests (2.1, 3.0)
client.setEndpointRole(new SetEndpointRoleRequest().endpointRole(EndpointRole.SERVER));    // Set Endpoint Role
client.pkcs11(new Pkcs11Request().function(0));                                 // PKCS#11; the number of the function in the profile
client.interop(new InteropRequest()                                             // Interop
    .interopFunction(InteropFunction.BEGIN).interopIdentifier("TC-1"));
```

Guides: [what the server supports](connecting.md#what-the-server-supports),
[asynchronous operations](batches.md#asynchronous-operations),
[another credential](connecting.md#user-names-passwords-and-other-credentials)
for the ticket of *Login*. `client.serve(handler)` sends *Set Endpoint
Role* itself ([answering the server](server-requests.md#answering-on-the-clients-connection)).

## What only a server sends

*Put* and *Notify* go from the server to the client. A program receives
them with a `Handler` ([answering the server](server-requests.md)). The
two methods exist for a program that plays the server's part, as the tests
of the binding and of a listener do:

```java
client.put(new PutRequest()                                                     // Put
    .uniqueIdentifier(key).putFunction(PutFunction.NEW)
    .object(client.get(new GetRequest().uniqueIdentifier(key)).object()));
client.notify(new NotifyRequest()                                               // Notify
    .uniqueIdentifier(key).attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE)));
```

## Not methods of `Operations`

| | How |
|---|---|
| A request started from what it always needs, as in Rust | `client.createAesKey(256)`, `client.get(key)`... and `.send()` ([shortcuts](shortcuts.md)) |
| Several requests in one message | `client.batch()` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.retire(id, reason).send()`: *Get Attributes*, *Revoke* if Active, *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object)) |
| Any request, with a `Call` (asynchronous indicator, vendor fields, the settings of that request) | `client.send(request, call)` ([a call](requests.md#more-than-the-fields-a-call)) |
| A response the library does not read into a record | `client.sendRaw(request)` or `sendRaw(request, call)`, the same of an `AsyncPool` ([requests](requests.md#payloads-the-library-does-not-read)) |
| A check or a preview without sending | `client.validateRequest(request)`, `client.previewRequest(request)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| The key of a managed object as bytes | `client.keyBytes(object)` ([keys](keys.md#importing-and-exporting-keys)) |
| An identifier inside an item, typed for the connection's version | `client.uniqueIdentifier(tag, text)` ([items](requests.md#items-any-structure-of-kmip)) |
