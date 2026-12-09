# Cryptography on the server

Part of the [Java guide](../java.md). The program sends data and gets the
result back; the key never leaves the server. That is what a key management
server is for: nothing that runs the program can leak the key, and the
server decides who may use it.

The library computes nothing itself, and neither does the JDK: no
`javax.crypto` is involved. Every operation on this page is a request to
the server, and what algorithms and modes exist is the server's to say
(`client.query(...)`, in [Connecting](connecting.md#what-the-server-supports)).

The fragments use a connected `client` and a `key` that is active
([the life of a key](keys.md#the-life-of-a-key)).

## Encrypt and decrypt

Program: [`Encrypt.java`](../../bindings/java/examples/Encrypt.java).

```java
// How to encrypt: AES in GCM mode, which also authenticates the data.
Item gcm = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES));
byte[] plaintext = "the invoice of March".getBytes(StandardCharsets.UTF_8);
// Authenticated but not encrypted: decrypting with other additional data fails.
byte[] context = "customer 42".getBytes(StandardCharsets.UTF_8);

EncryptResponse encrypted = client.encrypt(new EncryptRequest()
    .uniqueIdentifier(key)
    .cryptographicParameters(gcm)
    .data(plaintext)
    .authenticatedEncryptionAdditionalData(context));

// Three things come back, and all three are needed to decrypt: store them
// together. None of them is secret.
byte[] ciphertext = encrypted.data();
byte[] iv = encrypted.ivCounterNonce();
byte[] tag = encrypted.authenticatedEncryptionTag();

DecryptResponse decrypted = client.decrypt(new DecryptRequest()
    .uniqueIdentifier(key)
    .cryptographicParameters(gcm)
    .data(ciphertext)
    .ivCounterNonce(iv)
    .authenticatedEncryptionTag(tag)
    .authenticatedEncryptionAdditionalData(context));
System.out.println(new String(decrypted.data(), StandardCharsets.UTF_8));
```

- **Say the parameters.** Without `.cryptographicParameters(...)` the server
  uses those stored with the key, or its own defaults, which differ between
  servers. Saying them in each request gives the same result on every
  server.
- **A field the server did not send is null.** `encrypted.ivCounterNonce()`
  is null for a mode without an IV, `authenticatedEncryptionTag()` for one
  that does not authenticate.
- **The IV.** If the mode needs one and the request gives none, the server
  chooses it and returns it. `.ivCounterNonce(bytes)` on the request gives
  one instead.
- **A wrong tag or other additional data** makes the server refuse the
  decryption: a `KmipException` of the kind `SERVER`.
- **The plaintext is in Java's memory**, in the array given and the array
  returned. `toString()` of a request or response shows only how many bytes
  (`data=<20 bytes>`), and the library erases its own copies; the arrays
  are the program's to erase ([secrets](safety.md#secrets)).
- **Not sent again.** If the connection is lost during an *Encrypt*, the
  library does not repeat it by itself: each use may count against the
  key's usage limits. A program for which repeating is harmless says so in
  its `Retry`
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).

## Sign and verify

Program: [`Sign.java`](../../bindings/java/examples/Sign.java).

```java
// RSASSA-PSS with SHA-256, said in every request.
Item pss = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
    Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA));
byte[] document = "pay 100 to Ana".getBytes(StandardCharsets.UTF_8);

byte[] signed = client.sign(new SignRequest()
    .uniqueIdentifier(privateKey)
    .cryptographicParameters(pss)
    .data(document)).signatureData();

SignatureVerifyResponse verified = client.signatureVerify(new SignatureVerifyRequest()
    .uniqueIdentifier(publicKey)
    .cryptographicParameters(pss)
    .data(document)
    .signatureData(signed));
boolean valid = verified.validityIndicator() == ValidityIndicator.VALID;
```

A signature that does not match is **not an exception**: the call succeeds
and `validityIndicator()` is `ValidityIndicator.INVALID`. Check it. The
private key needs `CryptographicUsageMask.SIGN` and the public key `VERIFY`
([other kinds of key](keys.md#other-kinds-of-key)); the public key can also
be fetched with *Get* and used locally.

`.digestedData(bytes)` instead of `.data(bytes)` signs a digest the program
computed.

## MAC, hash and random bytes

```java
byte[] message = "a message".getBytes(StandardCharsets.UTF_8);

// A message authentication code, and its check.
byte[] mac = client.mac(new MacRequest().uniqueIdentifier(key).data(message)).macData();
MacVerifyResponse checked = client.macVerify(new MacVerifyRequest()
    .uniqueIdentifier(key).data(message).macData(mac));
boolean authentic = checked.validityIndicator() == ValidityIndicator.VALID;

// A digest: no key, the algorithm in the parameters.
byte[] digest = client.hash(new HashRequest()
    .cryptographicParameters(Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256)))
    .data(message)).data();

// Random bytes from the server's generator.
byte[] random = client.rngRetrieve(new RngRetrieveRequest().dataLength(32)).data();
```

KMIP 3.0 adds key encapsulation: `client.encapsulate(...)` with a public
key and `client.decapsulate(...)` with the private one.

## Data in several requests

Data that does not fit in one message, or that arrives in parts, is sent in
several requests that the server joins. The first says so; each answer
carries a *Correlation Value* that the next request gives back:

```java
EncryptResponse first = client.encrypt(new EncryptRequest()
    .uniqueIdentifier(key)
    .data("part one, ".getBytes(StandardCharsets.UTF_8))
    .initIndicator(true));
byte[] correlation = first.correlationValue();
EncryptResponse middle = client.encrypt(new EncryptRequest()
    .uniqueIdentifier(key)
    .data("part two, ".getBytes(StandardCharsets.UTF_8))
    .correlationValue(correlation));
EncryptResponse last = client.encrypt(new EncryptRequest()
    .uniqueIdentifier(key)
    .data("part three".getBytes(StandardCharsets.UTF_8))
    .correlationValue(correlation)
    .finalIndicator(true));
```

Each response has the ciphertext of what the server could process so far.
`DecryptRequest`, `SignRequest`, `SignatureVerifyRequest`, `MacRequest`,
`MacVerifyRequest` and `HashRequest` have the same three setters. Not every
server streams; a *Query* with `QueryFunction.QUERY_CAPABILITIES` is where a
server says whether it does.
The largest message the library reads is a setting, 16 MiB by default
([settings](settings.md#what-is-accepted)).

## What comes out of an operation going into the next

In a [batch](batches.md), the data of a request can be the result of an
earlier one, without the program seeing it: `OperationData.outputOf(...)`
and `OperationData.index(n)` in place of the bytes.
