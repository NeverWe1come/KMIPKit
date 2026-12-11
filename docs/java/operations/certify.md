# Certify (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server signs a certificate, with the authority it is configured
with, and stores it. The request names a public key of the server or
brings a certificate request (PKCS#10) made elsewhere. The certificate
is then read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.certify` |
| Request | `CertifyRequest` |
| Response | `CertifyResponse` |

<!-- /generated -->

## Basic example

A certificate for a public key of the server. The attributes say the type
of the certificate and its subject.

```java
Id issued = client.certify(publicKey)
    .attribute(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509))
    .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_CN, "invoices.example.com"))
    .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_O, "Example"))
    .send().uniqueIdentifier();

Item object = client.get(issued).send().object();
byte[] der = object.child(Tag.CERTIFICATE_VALUE).bytesValue();
Files.write(Path.of("invoices.der"), der);
```

Servers differ in how they read the subject and in which authority signs.
Some need attributes of their own ([vendors](../vendors.md)).

## Advanced example

A certificate from a request (PKCS#10) made in another machine, whose
private key never leaves it. The link says which key of the server signs.
What the request says, such as its subject, wins over the attributes.

```java
static byte[] signRequest(Client client, byte[] pkcs10, String authorityKey) {
    // A link is a structure in KMIP 2.x, and an attribute for each kind in 3.0.
    Item signer = client.version() == KmipVersion.V3_0
        ? Item.reference(Tag.PRIVATE_KEY_LINK, authorityKey)
        : Item.structure(Tag.LINK,
            Item.enumeration(Tag.LINK_TYPE, LinkType.PRIVATE_KEY_LINK),
            client.uniqueIdentifier(Tag.LINKED_OBJECT_IDENTIFIER, authorityKey));

    Id issued = client.certify(new CertifyRequest()
        .certificateRequestType(CertificateRequestType.PKCS_10)
        .certificateRequestValue(pkcs10)
        .attributes(new Attributes()
            .addItem(signer)
            .addName("partner-certificate"))).uniqueIdentifier();

    return client.get(issued).send().object().child(Tag.CERTIFICATE_VALUE).bytesValue();
}
```

KMIP leaves to the server which authority signs when the request does not
say it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `certificateRequestType` | `int` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificateRequestValue` | `byte[]` | *Certificate Request Value*: the certificate request. |
| `attributes` | `Attributes` | *Attributes* for the new certificate. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes, and servers differ in how they want it.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
