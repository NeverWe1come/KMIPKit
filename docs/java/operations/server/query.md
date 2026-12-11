# Query, sent by the server (Java)

<!-- generated: about -->

Part of the [Java guide](../../../java.md): [every operation](../../operations.md).

The library answers by itself, with the operations it accepts from a
server and the object types of the KMIP version. A program can change
the answer, for example to say its name.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

There is nothing to write. A handler without `onQuery` answers with the
operations the library accepts from a server and the object types of the
KMIP version.

```java
Handler handlerWithItsOwnQuery = new Handler()
    .onPut(put -> System.out.println("put " + put.uniqueIdentifier().text()));
ServeEnd end = client.serve(handlerWithItsOwnQuery);   // a Query is answered here
System.out.println("the connection ended: " + end);
```

## Advanced example

The client says who it is, and says only what it does: this one takes new
keys but has no use for a *Notify*. `onQuery` gets the answer of the library
and returns the one to send.

```java
static Handler presentingItself(java.util.function.Consumer<PutRequest> store) {
    return new Handler()
        .onPut(store)
        .onQuery((query, version, answer) -> {
            List<Integer> asked = query.queryFunctions();
            QueryResponse mine = answer;
            if (asked.contains(QueryFunction.QUERY_OPERATIONS) && answer.operations() != null) {
                List<Integer> operations = new ArrayList<>(answer.operations());
                operations.remove(Integer.valueOf(Operation.NOTIFY));
                mine = mine.withOperations(operations);
            }
            if (asked.contains(QueryFunction.QUERY_OBJECTS)) {
                mine = mine.withObjectTypes(List.of(ObjectType.SYMMETRIC_KEY));
            }
            if (asked.contains(QueryFunction.QUERY_SERVER_INFORMATION)) {
                mine = mine.withVendorIdentification("Example backups 2.4");
            }
            return mine;
        });
}
```

Each `with...` method returns a copy of the answer with one field changed.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `queryFunctions` | `List<Integer>` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `objectGroups` | `Item` | *Object Groups*: answer for the members of these groups only. An item with tag `ObjectGroups`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `operations` | `List<Integer>` | *Operation*, once for each one supported. Values of `Operation`. |
| `objectTypes` | `List<Integer>` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendorIdentification` | `String` | *Vendor Identification*: who made the server. |
| `serverInformation` | `Item` | *Server Information*. An item with tag `ServerInformation`. |
| `applicationNamespaces` | `List<String>` | *Application Namespace*, once for each one supported. |
| `extensionInformation` | `List<Item>` | *Extension Information*, once for each extension. Items with tag `ExtensionInformation`. |
| `attestationTypes` | `List<Integer>` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rngParameters` | `List<Item>` | *RNG Parameters*, once for each random number generator. Items with tag `RngParameters`. |
| `profileInformation` | `List<Item>` | *Profile Information*, once for each profile. Items with tag `ProfileInformation`. |
| `validationInformation` | `List<Item>` | *Validation Information*, once for each validation. Items with tag `ValidationInformation`. |
| `capabilityInformation` | `List<Item>` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `CapabilityInformation`. |
| `clientRegistrationMethods` | `List<Integer>` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaultsInformation` | `Item` | *Defaults Information*. An item with tag `DefaultsInformation`. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks* the server supports. |
| `credentialInformation` | `Item` | *Credential Information*. KMIP 3.0. An item with tag `CredentialInformation`. |

## What can go wrong

- **Saying more than is done**: the server will send what the answer lists.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
