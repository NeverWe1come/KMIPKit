# Envelope encryption

From 1.1.0 on. Encrypt data in the program, with a key of its own that a
key of the KMS protects. The KMS never sees the data, its key never leaves
it, and changing that key does not mean encrypting the data again.

- **Sealing** makes a random *data key* (32 bytes, from OpenSSL), encrypts
  the data with it here (AES-256-GCM, in segments), and asks the KMS to
  encrypt the data key with the *KMS key* (one *Encrypt*). The sealed data
  holds both: the data encrypted, and the data key that only the KMS can
  open.
- **Opening** asks the KMS to decrypt the data key (one *Decrypt*) and
  decrypts the data here.
- **The context** is bytes of yours, such as `table=users;column=iban;id=42`,
  that are not stored and must be the same to open. Sealed data copied to
  another row, column or file does not open there.

The format of what is sealed, and its cryptography, are in
[envelope/format.md](envelope/format.md); why it is made so, in
[decision 0043](decisions/0043-envelope-encryption.md).

## When to use it, and when not

| Use it for | Rather not for |
|---|---|
| Fields of a database: an IBAN, a document number, a column of personal data. | A few bytes that the KMS can encrypt itself, if a call per value is acceptable: *Encrypt* with the KMS key is simpler ([the operation](kmip.md)). |
| Files, backups, exports, of any size: the KMS sees 32 bytes per file. | Data that must be searched or sorted while encrypted: it is opaque. |
| Many messages at a rate the KMS would not take one by one (with [reuse](#reusing-a-data-key-and-caching-opened-ones)). | Keys of a protocol (TLS, signatures): those are the KMS's keys, not data. |
| Rotating the KMS key without touching the data ([rewrap](#rotating-the-kms-key-rewrap)). | Data another program must open without KMIPKit: the format is KMIPKit's own, documented, but no other tool reads it today. |

The KMS key is an AES key, *Active*, whose *Cryptographic Usage Mask* has
*Encrypt* and *Decrypt*, on a server that does AES-GCM with additional data
([which servers](#servers)).

## The simplest example

Seal a field and open it, in each language. The client is a connected
client (or one taken from a pool), and `key` the *Unique Identifier* of the
KMS key.

Rust ([`envelope.rs`](../crates/kmipkit/examples/envelope.rs)):

```rust
use kmipkit::envelope::Envelope;

let envelope = Envelope::new(key.to_string());
let sealed = envelope.seal(&mut client, b"ES91 2100 0418 4502 0005 1332", b"users.iban")?;
let opened = envelope.open(&mut client, &sealed, b"users.iban")?; // a Secret
```

C ([`envelope.c`](../crates/kmipkit-ffi/examples/envelope.c)):

```c
kmip_envelope *envelope = NULL;
kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
kmip_envelope_new(key, &envelope, &error);
kmip_envelope_seal(envelope, client, data, data_len, (const uint8_t *)"users.iban", 10,
                   &sealed, &error);
kmip_envelope_open(envelope, client, sealed.data, sealed.len, (const uint8_t *)"users.iban",
                   10, &opened, &error);
```

Java ([`EnvelopeExample.java`](../bindings/java/examples/EnvelopeExample.java)):

```java
try (Envelope envelope = new Envelope(key)) {
    byte[] sealed = envelope.seal(client, data, "users.iban".getBytes(UTF_8));
    byte[] opened = envelope.open(client, sealed, "users.iban".getBytes(UTF_8));
}
```

C# ([`EnvelopeExample.cs`](../bindings/csharp/examples/EnvelopeExample.cs)):

```csharp
using var envelope = new Envelope(key);
byte[] sealedData = envelope.Seal(client, data, "users.iban"u8);
byte[] opened = envelope.Open(client, sealedData, "users.iban"u8);
```

C++ ([`envelope.cpp`](../bindings/cpp/examples/envelope.cpp)):

```cpp
kmipkit::Envelope envelope{key};
auto sealed = envelope.seal(client, data, "users.iban");
auto opened = envelope.open(client, sealed, "users.iban");
```

Python ([`envelope.py`](../bindings/python/examples/envelope.py)):

```python
envelope = kmipkit.Envelope(key)
sealed = envelope.seal(client, data, b"users.iban")
opened = envelope.open(client, sealed, b"users.iban")
```

Go ([`envelope`](../bindings/go/examples/envelope/main.go)):

```go
envelope, err := kmipkit.NewEnvelope(key)
defer envelope.Close()
sealed, err := envelope.Seal(client, data, []byte("users.iban"))
opened, err := envelope.Open(client, sealed, []byte("users.iban"))
```

Every language goes through the C library: the cryptography is written
once, in Rust. Each language's page: [Rust](rust/envelope.md),
[C](c/envelope.md), [Java](java/envelope.md), [C#](csharp/envelope.md),
[C++](cpp/envelope.md), [Python](python/envelope.md), [Go](go/envelope.md).

It is **synchronous only**, in every language: the asynchronous clients
have no envelope in this version. With a pool, take a client from it for
each call; one envelope serves many threads at once.

## Fields of a database

Seal each value with a context that names where it lives, and store the
sealed bytes (a `BYTEA`, a `VARBINARY`, base64 in a text column). A value of
up to 64 KiB takes one segment: the sealed bytes are the value plus 16
bytes of tag, plus a header of about 160 bytes (76, and the key's
identifier, IV, tag and data key encrypted by the KMS).

- **The context**: the table, the column and the row's own key
  (`users.iban.42`). A value copied to another row does not open there.
  Do not put in it what changes (a version, a date): the same context is
  needed to open.
- **One call to the KMS per value**, to seal and to open. For many values
  at once, [reuse and cache](#reusing-a-data-key-and-caching-opened-ones)
  cut that, at a cost.

## Files

`seal_file` and `open_file` (with each language's spelling) take two
paths, and stream: memory stays at two segments whatever the size.

- The target is written to a new file beside it, with a random name, and
  renamed to the target only at the end: it is whole or untouched.
- Opening writes that new file with permissions for its owner only (on
  Unix; on Windows it gets those of its directory) and renames it only
  once the last segment is verified. A failure removes it and leaves the
  target as it was: no plaintext is left behind.
- Sealing and rewrapping write their new file for its owner only too: a
  target that others could read is the owner's alone afterwards (`chmod` it
  again if a group must read the sealed file).

The streams (`seal_stream`, `open_stream`) are for data that is not a
file: a socket, an upload. **Opening a stream writes data before its end
is verified**: each segment is authenticated before it is written, but
data cut short at a segment's edge is found only at the end. When it
fails, discard everything it wrote.

## Rotating the KMS key: rewrap

The KMS key can be rotated without encrypting the data again:

1. Make the new KMS key (`rotate` of [crypto-agility](agility.md#rotating-a-key)
   does it by name, or *Re-key*).
2. Make the envelope with the new key and `accept` the old one: what it
   seals uses the new key, and it opens what either sealed.
3. Rewrap the stored data when convenient: `rewrap(client, sealed,
   new_key)` asks the KMS to decrypt the data key with the old key and
   encrypt it with the new one. Only the key part changes; the data is
   copied, not decrypted, and the context is not needed. `rewrap_file`
   does it for files, in place if asked.
4. When nothing is sealed with the old key, stop accepting it and revoke
   it in the KMS.

`info(sealed)` says which KMS key a piece of sealed data names, and its
sizes, without the KMS: to find what is left to rewrap.

### From the terminal

The command line [`kmipkit`](cli.md) (from 1.1.0 on) seals, opens, rewraps
and inspects files in the same format:

```bash
kmipkit encrypt q4.pdf --key-id OLD --out q4.pdf.sealed --context q4
kmipkit inspect q4.pdf.sealed                    # which KMS key, without the KMS
kmipkit rewrap q4.pdf.sealed --to NEW            # after rotating the KMS key
kmipkit decrypt q4.pdf.sealed --out q4.pdf --context q4
```

## Which keys it opens with

The identifier of the KMS key is written in the sealed data, and anyone
who can write the data can change it. So an envelope opens only with its
own key and those added with `accept`: data that names another fails
before anything is sent (kind `Configuration`). `accept_any_key` opens
with whatever key the data names, among those the client may use: for a
program that only ever talks to a KMS whose keys are all for this.

## Reusing a data key and caching opened ones

Both are off by default, and both trade the KMS's view of each message for
fewer calls to it.

| Setting | What it saves | What it costs |
|---|---|---|
| `reuse_data_key(messages, time)` | One *Encrypt* of the KMS for up to `messages` messages sealed within `time`. Each message still has a key of its own, derived with a fresh salt, so no two messages share a payload key. | If that data key leaks (it is in the program's memory while reused), every message it sealed opens. The KMS no longer sees, logs or can refuse each message. |
| `cache_data_keys(entries, time)` | One *Decrypt* of the KMS per data key, for up to `entries` keys each kept for `time`. The context and the data are still checked every time. | Data keys stay in the program's memory, in `Secret`s erased when evicted. The KMS no longer sees or can refuse those opens; a KMS key revoked or a user's rights removed still opens until the entry expires. An entry past its time is erased at the next open, or when the cache is turned off or the envelope freed. |

Choose the limits by the harm one leaked key would do: a few hundred
messages and a few minutes, not millions and days. Zero for either number
turns the setting off.

## Errors

| What | Kind | Message |
|---|---|---|
| The data was changed, cut, reordered or extended; the context is another; the KMS key is another one the envelope accepts | `Integrity` | One text for all, which does not say which: "the sealed data does not open: it was changed, or the context or the key is not the one it was sealed with". |
| The part of the header the KMS opens (the wrapped data key, its IV or tag) was changed | `Integrity`, or `Server` | `Integrity` with the same text when the KMS answers *Cryptographic Failure*, as Cosmian KMS does; a KMS that refuses with another reason gives its own, as for any call. |
| It is not sealed data: another magic, an unknown version, suite, flag or wrapping method, a length out of bounds, a header cut short | `Integrity` | "this is not sealed data KMIPKit can open: ..." with what. |
| A KMS key the envelope does not accept; a segment size out of bounds; a file or stream that cannot be read or written | `Configuration` | What, and which. |
| The KMS refused (a key that is not *Active*, not allowed to *Encrypt*) | `Server` | The server's reason, as for any call. |
| The request hook or a policy refused the *Encrypt* or *Decrypt* | `Refused` | The reason. |

What does not open must not be used. `Integrity` from data that should
open is worth an alert: data at rest was changed, or the program mixed
contexts.

## With crypto-agility policies

Sealing and opening are calls of the client like any other, so the
[request hook and the policies](agility.md#how-it-is-applied) apply to
them. What a policy must allow for an envelope to work:

- *Encrypt* and *Decrypt* on the KMS key, with *Cryptographic Algorithm*
  AES, *Block Cipher Mode* GCM, an *IV/Counter/Nonce* of 12 bytes chosen
  by the client, and *Authenticated Encryption Additional Data*.
- No rule that fills *Random IV* in those requests: the envelope gives its
  own IV.
- The KMS key's recipe with *Cryptographic Usage Mask* [Encrypt, Decrypt]
  (the KMS checks it).

A policy that refuses AES-GCM refuses envelopes; one that only reports
(Warn) lets them through and says so. The data's own encryption, here in
the program, is AES-256-GCM whatever the policy says: the suite is in the
format, and a policy cannot change it.

## Servers

The data key is wrapped by *Encrypt* with AES-GCM and additional data,
and the IV chosen by the client: Utimaco ESKM 8.54.9 and PQCToday KMIP
0.17.0 refuse additional data without an IV, and Cosmian KMS 5.30.0 takes
either ([the interop reports](interop.md)). AES Key Wrap is not offered:
no server measured needs it. Each language's example is the check to run
against a server.

Sealing, opening and the refusal of another context were tried on Cosmian KMS
5.30.0 (KMIP 2.1), Utimaco ESKM 8.54.9 (2.1 and 3.0) and PQCToday KMIP 0.17.0
(3.0).

## Limits

- The format is version 1, suite 1 (AES-256-GCM, HKDF-SHA-256). Another
  suite would be a new number; data sealed today keeps opening.
- A message has at most 2^32 segments: 256 TiB with 64 KiB segments.
- One KMS key should protect at most 2^32 data keys (one for each message,
  without reuse): its IVs are random, and that is the limit NIST SP 800-38D
  gives for them. Change to a new KMS key before.
- Segments of 16 bytes to 16 MiB. The KMS key's identifier up to 1024
  bytes.
- Synchronous only.
- The opened bytes are erased where the language lets the library do it
  (Rust's `Secret`, C's `kmip_buffer`); a copy the program makes is its to
  erase ([secrets.md](secrets.md)).
- The threat model is in [what it protects against](evaluating/security.md#envelope-encryption).
