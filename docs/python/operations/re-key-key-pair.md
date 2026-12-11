# Re-key Key Pair (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_key_key_pair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

Replaces a pair with a new one that has the same attributes. The request
names the private key only.

```python
replaced = client.re_key_key_pair(private_key)
print("new private key:", replaced.private_key_unique_identifier)
print("new public key:", replaced.public_key_unique_identifier)
```

## Advanced example

Replaces a pair with a longer one and asks for the certificate of the new
public key, because the old certificate is for the old key.

```python
from kmipkit import Attributes
from kmipkit.constants import CertificateType, Tag

replaced = client.re_key_key_pair(
    private_key,
    common_attributes=Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 4096),
)
for identifier in (replaced.private_key_unique_identifier, replaced.public_key_unique_identifier):
    client.activate(identifier)

certified = client.certify(
    replaced.public_key_unique_identifier,
    attributes=Attributes()
    .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .add_text(Tag.CERTIFICATE_SUBJECT_CN, "orders.example.com")
    .add_text(Tag.CERTIFICATE_SUBJECT_O, "Example"),
)
print("sign with", replaced.private_key_unique_identifier)
print("and send the certificate", certified.unique_identifier)
```

If the old pair was Active and its dates were copied, the new one may be
Active already; a server can then refuse `activate`. Read the *State* first
if you do not know which one it is.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `str \| Id \| None` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `int \| None` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `common_attributes` | `Attributes \| None` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `Attributes \| None` | *Private Key Attributes*. |
| `public_key_attributes` | `Attributes \| None` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `Sequence[int] \| None` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `Sequence[int] \| None` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `Sequence[int] \| None` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `str \| Id` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `str \| Id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
