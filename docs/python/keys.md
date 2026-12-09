# Keys, certificates and attributes

What a program does with the objects of a KMIP server: make them, find
them, put them in use, rotate and retire them, read and change their
attributes, take them out and bring them in, and have certificates issued.
The programs are
[`key_lifecycle.py`](../../bindings/python/examples/key_lifecycle.py),
[`wrap_export.py`](../../bindings/python/examples/wrap_export.py) and
[`certificate.py`](../../bindings/python/examples/certificate.py); the
fragments below use a connected `client` ([connecting](connecting.md)).

| To | Read |
|---|---|
| Create, find, activate, rotate, revoke and destroy a key | [The life of a key](#the-life-of-a-key) |
| Read, set, change and delete attributes | [Attributes](#attributes) |
| Find objects by what they are | [Locate](#locate) |
| Bring a key you have; take one out, in the clear or wrapped | [Getting keys in and out](#getting-keys-in-and-out) |
| Have a key pair certified | [Certificates](#certificates) |

## The life of a key

A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
use it yet), becomes Active, and is revoked (Deactivated or Compromised)
when it is retired. KMIP destroys an object only in the Pre-Active or
Deactivated state (KMIP 2.1 §6.1.15), so an Active key is revoked first: that
works with every server, and records why. The library does not check the
state; the server does, and not every server follows the rule (Cosmian KMS
5.30.0 destroys an Active key).

```python
from kmipkit import Attributes, RevocationReason
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    RevocationReasonCode,
    Tag,
)

# Create: the server makes the key; it never has to leave the server.
attributes = (
    Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .add_name("payments-2026")
    .add_mask(
        Tag.CRYPTOGRAPHIC_USAGE_MASK,
        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
)
created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
key_id = created.unique_identifier

client.activate(unique_identifier=key_id)               # usable from now on

# Rotate: a new key with the same attributes; the server links the two.
rotated = client.re_key(unique_identifier=key_id).unique_identifier

# Retire: revoke says why, then destroy.
reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "the contract ended")
client.revoke(unique_identifier=key_id, revocation_reason=reason.to_item())
client.destroy(unique_identifier=key_id)
```

- The usage mask says what the key may do; the server refuses the rest.
- `create_key_pair` makes a private and a public key at once, with
  `common_attributes`, `private_key_attributes` and
  `public_key_attributes` ([certificates](#certificates)).
- `deactivate`, `archive`, `recover`, `obliterate` and the other operations
  of a key's life are methods too ([every operation](operations.md)).
- A *Create* whose answer was lost may have made the key, so it is never
  sent again by itself: find it by name before trying again
  ([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)).

## Attributes

Attributes are given to *Create* and *Register* as an `Attributes` list
([how lists are built](requests.md#attributes)). On an existing object they
are read and changed one by one, each attribute an `Item`:

```python
from kmipkit import Item
from kmipkit.constants import State, Tag

# Read some, by tag; without any, the server returns them all.
wanted = [Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE)]
read = client.get_attributes(unique_identifier=key, attribute_references=wanted)
state = read.attributes.get(Tag.STATE)
if state is not None and state.get_enumeration() == State.ACTIVE:
    print("in use")

names = client.get_attribute_list(unique_identifier=key)   # which attributes it has

# Change: set (add or replace), add one more, modify, delete.
client.set_attribute(unique_identifier=key, new_attribute=Item.text(Tag.OBJECT_GROUP, "finance"))
client.add_attribute(unique_identifier=key, new_attribute=Item.text(Tag.OBJECT_GROUP, "audit"))
client.modify_attribute(
    unique_identifier=key,
    current_attribute=Item.text(Tag.OBJECT_GROUP, "audit"),
    new_attribute=Item.text(Tag.OBJECT_GROUP, "audit-2026"),
)
client.delete_attribute(
    unique_identifier=key, current_attribute=Item.text(Tag.OBJECT_GROUP, "audit-2026")
)
```

An *Attribute Reference* is an `Item.enumeration` whose value is the tag of
the attribute. A server may refuse to change the attributes it manages
itself (*State*, *Unique Identifier*): that is a `ServerError`.

## Locate

*Locate* finds the objects that have the attributes given:

```python
from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Tag

found = client.locate(
    attributes=Attributes()
    .add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_text(Tag.OBJECT_GROUP, "finance"),
    maximum_items=100,
)
for identifier in found.unique_identifiers or ():
    print(identifier)
by_name = client.locate(attributes=Attributes().add_name("payments-2026")).unique_identifiers
```

`maximum_items` and `offset_items` page through many results;
`located_items` says how many there are, if the server tells.

## Getting keys in and out

**Bringing a key in** is *Register*, with the object as an `Item`.
`SymmetricKey` and its `KeyBlock` build it from named fields:

```python
from kmipkit import Attributes, KeyBlock, SymmetricKey
from kmipkit.constants import CryptographicAlgorithm, KeyFormatType, ObjectType

material = bytearray(32)  # the key, from wherever it comes
block = KeyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256)
symmetric_key = SymmetricKey(block).to_item()
material[:] = bytes(len(material))  # the item has its own copy; erase this one
registered = client.register(
    object_type=ObjectType.SYMMETRIC_KEY,
    object=symmetric_key,
    attributes=Attributes().add_name("imported-key"),
)
```

The other objects of *Register* are built the same way, each with its
`ObjectType`:

| Object | Built with | Usually |
|---|---|---|
| *Symmetric Key* | `SymmetricKey(KeyBlock(...))` | `KeyFormatType.RAW` |
| *Private Key* | `PrivateKey(KeyBlock(...))` | `KeyFormatType.PKCS_8` |
| *Public Key* | `PublicKey(KeyBlock(...))` | `KeyFormatType.X_509` (SubjectPublicKeyInfo) |
| *Secret Data* | `SecretData(SecretDataType.PASSWORD, KeyBlock(...))` | `KeyFormatType.OPAQUE` |
| *Certificate* | `Certificate(CertificateType.X_509, der)` | DER |

They are the item `Item.structure(Tag.SYMMETRIC_KEY, Item.structure(Tag.KEY_BLOCK,
...))` would be ([items](requests.md#items)); the
`repr` of a `KeyBlock` leaves its key material out.

**Taking it out in the clear** is *Get*; `key_bytes` reads the key out of
the object whatever format the server sent it in. A server gives a key out
like this only if it is extractable and not sensitive.

```python
got = client.get(unique_identifier=key)
key_material = got.object.key_bytes(client.version)   # bytes, in Python's memory
```

**Taking it out wrapped**: the same *Get*, with a *Key Wrapping
Specification* that names the key to wrap it with. AES Key Wrap without
encoding gives what any implementation of RFC 3394 unwraps:

```python
from kmipkit import CryptographicParameters, Item
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    EncodingOption,
    Tag,
    WrappingMethod,
)

specification = Item.structure(
    Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    Item.structure(
        Tag.ENCRYPTION_KEY_INFORMATION,
        # Inside an item the identifier has the type of the connection's version.
        Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, wrapping_key, client.version),
        CryptographicParameters(
            block_cipher_mode=BlockCipherMode.NISTKEYWRAP,
            cryptographic_algorithm=CryptographicAlgorithm.AES,
        ).to_item(),
    ),
    Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
)
wrapped = client.get(unique_identifier=key, key_wrapping_specification=specification)
block = wrapped.object.child(Tag.KEY_BLOCK)
value = block.child(Tag.KEY_VALUE) if block is not None else None
wrapped_bytes = value.get_bytes() if value is not None else None   # 40 bytes for a 256-bit key
```

*Export* and *Import* do the same with the object's
attributes along: `client.export(...)` returns `object` and `attributes`,
and `client.import_(...)` (with a `_`: `import` is a keyword of Python)
takes them. The whole program, with the checks, is
[`wrap_export.py`](../../bindings/python/examples/wrap_export.py).

## Certificates

A certificate is a managed object like a key. The server issues one for a
public key with *Certify*:

```python
from kmipkit import Attributes
from kmipkit.constants import CertificateType, CryptographicAlgorithm, CryptographicUsageMask, Tag

pair = client.create_key_pair(
    common_attributes=Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2048),
    private_key_attributes=Attributes().add_mask(
        Tag.CRYPTOGRAPHIC_USAGE_MASK,
        CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
    ),
    public_key_attributes=Attributes().add_mask(
        Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY
    ),
)
certified = client.certify(
    unique_identifier=pair.public_key_unique_identifier,
    attributes=Attributes()
    .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .add_text(Tag.CERTIFICATE_SUBJECT_CN, "payments.example.com"),
)
got = client.get(unique_identifier=certified.unique_identifier)
value = got.object.child(Tag.CERTIFICATE_VALUE)
der = value.get_bytes() if value is not None else None   # the certificate, in DER
```

Without an issuer the certificate is self-signed with the private key of
the pair. A certificate request made elsewhere is given as
`certificate_request_type` and `certificate_request_value` instead of the
public key. Servers differ in how they read the subject: Cosmian KMS 5.30.0
refuses the attributes of KMIP for it and reads a structure of its own,
`Cosmian.CertificateAttributes` of `kmipkit.vendors`
([vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate)), which
[`certificate.py`](../../bindings/python/examples/certificate.py) sends
when `KMIP_VENDOR=cosmian`.
