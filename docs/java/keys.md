# Keys, certificates and attributes

Part of the [Java guide](../java.md). The programs named here are in
[`bindings/java/examples/`](../../bindings/java/examples/README.md), which
says how to run them.

A key on a KMIP server is an *object* with an identifier the server chose,
a set of *attributes* (its name, algorithm, length, what it may be used
for) and a *state*. [kmip.md](../kmip.md) explains the model; this page is
how to work with it from Java.

## The life of a key

Program: [`KeyLifecycle.java`](../../bindings/java/examples/KeyLifecycle.java).

A key is created *Pre-Active* (nobody can use it yet), becomes *Active*,
and must be revoked before it can be destroyed. The server enforces the
order.

```java
// 1. Create. The server makes the key; it never has to leave it. The usage
//    mask says what the key may do, and the server refuses the rest.
String created = client.create(new CreateRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addName("backups-2026")
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)))
    .uniqueIdentifier().text();

// 2. Activate: from now on the key can be used.
client.activate(new ActivateRequest().uniqueIdentifier(created));

// 3. Rotate: a new key with the same attributes replaces this one. The
//    server links the two, so the old one can still decrypt old data.
String rotated = client.reKey(new ReKeyRequest().uniqueIdentifier(created))
    .uniqueIdentifier().text();

// 4. Retire. Revoking says why, and makes the key one KMIP lets be
//    destroyed.
client.revoke(new RevokeRequest()
    .uniqueIdentifier(created)
    .revocationReason(Structures.revocationReason(
        RevocationReasonCode.CESSATION_OF_OPERATION, "replaced by " + rotated)));
client.destroy(new DestroyRequest().uniqueIdentifier(created));
```

- **Revoking** with the reason `KEY_COMPROMISE` (or `CA_COMPROMISE`) leaves
  the key *Compromised*; any other reason leaves it *Deactivated*.
  `.compromiseOccurrenceDate(seconds)` says when.
- **Destroying** erases the key material; a server may keep the attributes.
  KMIP destroys an object only in the *Pre-Active* or *Deactivated* state
  (KMIP 2.1 §6.1.15), so revoke an active key first: that works on every
  server. Whether a server refuses to destroy an active key is up to the
  server: Cosmian KMS 5.30.0 destroys it.
  KMIP 3.0 adds `client.deactivate(...)` and `client.obliterate(...)`, which
  an older connection refuses before sending
  ([versioning.md](../versioning.md)).
- **Archive and recover** (`client.archive`, `client.recover`) move an
  object to and from offline storage, where the server has it.

The program leaves nothing behind when a step fails: it retires what it
created in a `finally`. A program of yours that creates keys in a test
should do the same.

## Other kinds of key

A key pair is two objects. Each gets its own usage mask; what both share
goes in the common attributes:

```java
CreateKeyPairResponse pair = client.createKeyPair(new CreateKeyPairRequest()
    .commonAttributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048))
    .privateKeyAttributes(new Attributes()
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN))
    .publicKeyAttributes(new Attributes()
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)));
Id signingKey = pair.privateKeyUniqueIdentifier();
Id verifyingKey = pair.publicKeyUniqueIdentifier();
```

An elliptic curve pair says its curve with
`.addEnumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256)` among the
common attributes.

A key derived from another, here with PBKDF2 from a secret the server
holds:

```java
Item derivation = Item.structure(Tag.DERIVATION_PARAMETERS,
    new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
    Item.bytes(Tag.SALT, new byte[16]),
    Item.integer(Tag.ITERATION_COUNT, 100_000));
Id derived = client.deriveKey(new DeriveKeyRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .uniqueIdentifiers(List.of(Id.of(key)))
    .derivationMethod(DerivationMethod.PBKDF2)
    .derivationParameters(derivation)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256))).uniqueIdentifier();
```

A secret that is not a key (a password, a seed) is a *Secret Data* object,
stored with [*Register*](#getting-keys-in-and-out). Split keys are
`client.createSplitKey` and `client.joinSplitKey`. Which algorithms,
lengths and curves a server has is the server's to say:
[what was tested](../interop.md) lists them for the server this project
tests against.

## Attributes

How `Attributes` and `Item` are built and read is in
[requests, responses, attributes and items](requests.md#attributes). This
section is the operations on an object's attributes.

**Reading them.**

```java
// Only the ones asked for, by tag. Without any, the server returns all. An
// Attribute Reference is an Enumeration whose value is the attribute's tag.
Attributes read = client.getAttributes(new GetAttributesRequest()
    .uniqueIdentifier(key)
    .attributeReferences(List.of(
        Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE),
        Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.NAME)))).attributes();
Item state = read.first(Tag.STATE);
if (state != null) {
    System.out.println("state: " + Kmip.valueName(Tag.STATE, state.enumerationValue()));
}
System.out.println("name: " + read.name());
for (Item attribute : read) {
    System.out.println(attribute.describe());
}

// Which attributes the object has, without their values.
List<Item> has = client.getAttributeList(new GetAttributeListRequest()
    .uniqueIdentifier(key)).attributeReferences();
System.out.println(has.size() + " attributes");
```

**Changing them.** The attribute is an item with the attribute's own tag:

```java
// One more value of an attribute that can have several.
client.addAttribute(new AddAttributeRequest()
    .uniqueIdentifier(key)
    .newAttribute(Item.text(Tag.OBJECT_GROUP, "finance")));
// This value, whether the attribute had one or not.
client.setAttribute(new SetAttributeRequest()
    .uniqueIdentifier(key)
    .newAttribute(Item.text(Tag.DESCRIPTION, "nightly backups")));
// A Name: a structure in KMIP 2.x and a Text String in 3.0, which
// Structures.name writes in the form of the connection's version.
client.addAttribute(new AddAttributeRequest()
    .uniqueIdentifier(key)
    .newAttribute(Structures.name("nightly-backups")));
// Another value for an attribute the object has.
client.modifyAttribute(new ModifyAttributeRequest()
    .uniqueIdentifier(key)
    .newAttribute(Item.text(Tag.CONTACT_INFORMATION, "sec@example.com")));
// The attribute, with all its values.
client.deleteAttribute(new DeleteAttributeRequest()
    .uniqueIdentifier(key)
    .attributeReference(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.CONTACT_INFORMATION)));
```

What may be changed, and when, is the server's to decide: most attributes
that describe the key itself (algorithm, length) are read-only, and a
server answers *Attribute Read Only* or *Permission Denied*
(`error.resultReason()`).

**An attribute the library cannot read.** An attribute of a newer KMIP
version or a vendor's own is kept whole, as the item it is. One that is not
encoded as KMIP says makes the response fail, unless the client was made
with `.unreadableAttributes(UnreadableAttributes.KEEP)`; then the response
is read without it and `response.unreadAttributes()` has it as it arrived
([interop.md](../interop.md#standard-first-flexible-on-request)).

## Finding objects: Locate

A program usually keeps the name it gave a key, not the identifier the
server chose. *Locate* returns the identifiers of the objects that have
every attribute given:

```java
for (Id found : client.locate(new LocateRequest()
        .attributes(new Attributes().addName("backups-2026"))).uniqueIdentifiers()) {
    System.out.println(found.text());
}

// By any attributes; a page at a time.
LocateResponse page = client.locate(new LocateRequest()
    .attributes(new Attributes()
        .addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addEnumeration(Tag.STATE, State.ACTIVE))
    .maximumItems(50)
    .offsetItems(100));
System.out.println(page.uniqueIdentifiers().size() + " of " + page.locatedItems());
```

Without attributes, *Locate* returns every object the client may see.
`locatedItems()`, when the server sends it, is how many objects match in
all; it is null when it does not.

## Getting keys in and out

Program: [`WrapExport.java`](../../bindings/java/examples/WrapExport.java).

**Out, in the clear.** *Get* returns the object. A server lets a key out
only if it is extractable and not sensitive; many keys should be neither.

```java
GetResponse got = client.get(new GetRequest().uniqueIdentifier(key));
byte[] bytes = client.keyBytes(got.object());
System.out.println(bytes.length + " bytes");
Arrays.fill(bytes, (byte) 0);      // the array is the program's to erase
```

`got.object()` is the managed object as an `Item`: a *Symmetric Key* with a
*Key Block* inside, which has the format, the algorithm and the length.
`client.keyBytes(object)` gives the key when it came as bytes (the Raw,
PKCS#1, PKCS#8, X.509 formats...), and throws a `KmipException` when the
object has none, as a wrapped key has not. `.keyFormatType(KeyFormatType.PKCS_8)`
on the request asks for a format.

The response holds the key too, in Java's memory, until the garbage
collector frees it; Java cannot erase it for you
([secrets](safety.md#secrets)).

**Out, wrapped.** The server encrypts the key with another key before
returning it, so it never travels or rests in the clear. *Key Wrapping
Specification* is a structure, built as an item:

```java
Item specification = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    Item.structure(Tag.ENCRYPTION_KEY_INFORMATION,
        // Inside an item, the client gives an identifier the type its
        // KMIP version uses.
        client.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, wrappingKey),
        new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.NISTKEYWRAP)      // RFC 3394
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .item()),
    // The key bytes alone, not a TTLV structure around them: what any
    // other implementation of RFC 3394 unwraps.
    Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING));
Item wrapped = client.get(new GetRequest()
    .uniqueIdentifier(key)
    .keyWrappingSpecification(specification)).object();
// The Key Value of a wrapped key is a Byte String; of one in the clear, a
// structure with the Key Material in it.
Item value = wrapped.child(Tag.KEY_BLOCK).child(Tag.KEY_VALUE);
System.out.println(value.bytesValue().length + " bytes, wrapped");
```

The wrapping key needs `CryptographicUsageMask.WRAP_KEY`, and must be
active.

**In.** *Register* stores an object the program has. `Structures` builds
the objects most programs register around a *Key Block* in the clear:

```java
byte[] material = new byte[32];    // the key the program has
Item object = Structures.symmetricKey(Structures.keyBlock(
    KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256));
Id registered = client.register(new RegisterRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .object(object)
    .attributes(new Attributes()
        .addName("imported")
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT))).uniqueIdentifier();
Arrays.fill(material, (byte) 0);
```

The item copied the bytes: erasing `material` does not erase the item's
copy, which lives until the garbage collector frees it.
`Structures.privateKey(keyBlock)` and `Structures.publicKey(keyBlock)` are
the keys of a pair (in `PKCS_8`, `PKCS_1` or `X_509`),
`Structures.secretData(SecretDataType.PASSWORD, Structures.keyBlock(KeyFormatType.OPAQUE, bytes))`
a secret, and `Structures.certificate(CertificateType.X_509, der)` a
certificate. The other kinds of object (opaque objects, split keys, PGP
keys) are built as the structure the specification gives each, with
`Item.structure`.

**From one server to another.** *Export* returns an object with all its
attributes, and *Import* stores it elsewhere under the identifier it had:

```java
static void copy(Client from, Client to, String key) {
    ExportResponse exported = from.export(new ExportRequest().uniqueIdentifier(key));
    to.import_(new ImportRequest()
        .uniqueIdentifier(exported.uniqueIdentifier())
        .objectType(exported.objectType())
        .object(exported.object())
        .attributes(exported.attributes()));
}
```

## Certificates

Program: [`Certificate.java`](../../bindings/java/examples/Certificate.java).

A certificate is a managed object like a key. *Certify* has the server
issue one for a public key it holds (or for a certificate request);
*Get* returns it in DER.

```java
// Without an issuer, the certificate is signed with the private key of the
// same pair: self-signed. The subject is one attribute per field.
Id issued = client.certify(new CertifyRequest()
    .uniqueIdentifier(publicKey)
    .attributes(new Attributes()
        .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
        .addText(Tag.CERTIFICATE_SUBJECT_CN, "service.example.com")
        .addText(Tag.CERTIFICATE_SUBJECT_O, "Example"))).uniqueIdentifier();

GetResponse fetched = client.get(new GetRequest().uniqueIdentifier(issued));
if (fetched.objectType() == ObjectType.CERTIFICATE) {
    byte[] der = fetched.object().child(Tag.CERTIFICATE_VALUE).bytesValue();
    System.out.println(der.length + " bytes of DER");
}
```

The DER bytes are what `java.security.cert.CertificateFactory` reads, for a
program that wants an `X509Certificate`.

- `client.reCertify(...)` renews one. `client.validate(...)` asks the server
  to validate a chain, given as certificates or as identifiers.
- A certificate you already have is stored with `client.register`, as a
  *Certificate* item: `Structures.certificate(CertificateType.X_509, der)`.
- How a server reads the subject varies. Cosmian KMS 5.30.0 refuses the
  standard attributes above and reads the subject only from a structure of
  its own, which `CosmianCertificateAttributes` builds; the program shows
  that form too (`KMIP_VENDOR=cosmian`), and
  [vendor extensions](vendors.md#cosmian-kms-certificate-attributes)
  explains it.
