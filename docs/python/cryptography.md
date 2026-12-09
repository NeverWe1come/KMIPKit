# Cryptography on the server

The server encrypts, decrypts, signs, verifies, computes MACs and hashes and
makes random bytes with keys that never leave it. Nothing is computed in
Python or in the library: they send the data and return what the server
answered. The programs are
[`encrypt.py`](../../bindings/python/examples/encrypt.py) and
[`sign.py`](../../bindings/python/examples/sign.py).

| To | Read |
|---|---|
| Encrypt and decrypt | [Encrypt and decrypt](#encrypt-and-decrypt) |
| Sign and verify | [Sign and verify](#sign-and-verify) |
| MAC, hash, random bytes | [MAC, hash and random bytes](#mac-hash-and-random-bytes) |
| Data too large for one request | [Data in several requests](#data-in-several-requests) |
| Give what one operation made to the next | [In a batch](#in-a-batch) |

How to compute is a *Cryptographic Parameters* structure, built as an
`Item`, field by field in any order: the library writes the fields as the
specification orders them. Saying it in every request, rather than relying
on the key's defaults, gives the same result on every server.

## Encrypt and decrypt

AES in GCM mode, which authenticates as well as encrypts:

```python
from kmipkit import Item, KmipError
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm, Tag

gcm = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
)
context = b"customer 42"  # authenticated, not encrypted: decrypting needs the same
encrypted = client.encrypt(
    unique_identifier=key,
    cryptographic_parameters=gcm,
    data=b"the invoice of March",
    authenticated_encryption_additional_data=context,
)
# All three are needed to decrypt: store them together. None is secret.
sealed, iv, tag = encrypted.data, encrypted.iv_counter_nonce, encrypted.authenticated_encryption_tag

try:
    decrypted = client.decrypt(
        unique_identifier=key,
        cryptographic_parameters=gcm,
        data=sealed,
        iv_counter_nonce=iv,
        authenticated_encryption_tag=tag,
        authenticated_encryption_additional_data=context,
    )
    plaintext = decrypted.data
except KmipError as refused:  # another context, or tampered data: the server refuses
    print(refused.message)
```

- The server chooses the IV unless the request gives one
  (`iv_counter_nonce`); a program that gives its own is responsible for
  never repeating it with the same key.
- Other modes and paddings are other values in the structure:
  `BlockCipherMode.CBC` with `Tag.PADDING_METHOD` and `PaddingMethod.PKCS5`,
  RSA with `PaddingMethod.OAEP` and a `Tag.HASHING_ALGORITHM`.
- The plaintext of a response is a secret: it is not in the `repr` of
  `DecryptResponse`, and the library erased its own copy once it was read
  into Python ([what is erased](safety.md#secrets)).

## Sign and verify

RSASSA-PSS with SHA-256, with a key pair made by `create_key_pair`
([keys](keys.md#certificates)):

```python
from kmipkit import Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    HashingAlgorithm,
    PaddingMethod,
    Tag,
    ValidityIndicator,
)

pss = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
    Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA),
)
signed = client.sign(unique_identifier=private_key, cryptographic_parameters=pss, data=b"pay 100 to Ana")
verified = client.signature_verify(
    unique_identifier=public_key,
    cryptographic_parameters=pss,
    data=b"pay 100 to Ana",
    signature_data=signed.signature_data,
)
valid = verified.validity_indicator == ValidityIndicator.VALID
```

A signature that does not match is not an error: the answer says
`ValidityIndicator.INVALID`. A digest computed elsewhere goes in
`digested_data` instead of `data`. Elliptic curves (`CryptographicAlgorithm.EC`,
`DigitalSignatureAlgorithm` in the parameters) and the post-quantum
algorithms of KMIP 3.0 are values of the same enumerations.

## MAC, hash and random bytes

```python
from kmipkit import Item
from kmipkit.constants import CryptographicAlgorithm, HashingAlgorithm, Tag, ValidityIndicator

hmac = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.HMAC_SHA256),
)
mac = client.mac(unique_identifier=key, cryptographic_parameters=hmac, data=data).mac_data
checked = client.mac_verify(
    unique_identifier=key, cryptographic_parameters=hmac, data=data, mac_data=mac
)
assert checked.validity_indicator == ValidityIndicator.VALID

sha256 = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
)
digest = client.hash(cryptographic_parameters=sha256, data=data).data

random_bytes = client.rng_retrieve(data_length=32).data
```

`rng_seed` gives the server entropy; `derive_key` derives a key from others
([every operation](operations.md)).

## Data in several requests

Data too large for one message is sent in parts: the first request says
`init_indicator=True`, the server answers with a `correlation_value`, each
following part gives it back, and the last says `final_indicator=True`.
Every operation on data has the three fields (*Encrypt*, *Decrypt*, *Sign*,
*Signature Verify*, *MAC*, *MAC Verify*, *Hash*):

```python
from kmipkit import Item


def hash_in_parts(parameters: Item, parts: list[bytes]) -> bytes | None:
    first = client.hash(cryptographic_parameters=parameters, data=parts[0], init_indicator=True)
    correlation = first.correlation_value
    for part in parts[1:-1]:
        correlation = client.hash(
            cryptographic_parameters=parameters, data=part, correlation_value=correlation
        ).correlation_value
    last = client.hash(
        cryptographic_parameters=parameters,
        data=parts[-1],
        correlation_value=correlation,
        final_indicator=True,
    )
    return last.data
```

Not every server offers it. A part of a stream cannot be repeated, so after
a lost connection the library never sends one again by itself
([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)):
the program starts the stream over.

## In a batch

In a batch, the *Data* of a request can be what an earlier request of the
same batch produced, and its key the object an earlier one made:
`DataSource.output_of(...)` and `Id.placeholder()`
([batches](batches.md#what-one-request-gives-the-next)).
