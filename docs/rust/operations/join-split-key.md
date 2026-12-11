# Join Split Key (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.join_split_key` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

This builds an AES key again from its three parts.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, ObjectType};

let parts = ["part-1", "part-2", "part-3"];    // identifiers from Create Split Key
let joined = client
    .join_split_key(ObjectType::SymmetricKey, parts)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .cryptographic_length(256)
    .cryptographic_usage_mask(
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    )
    .send()?;
println!("the key is {}", joined.unique_identifier);
```

## Advanced example

The result may also be *Secret Data*, such as a recovery password. Two parts
are enough here, because the secret was split with a threshold of two. The
parts are destroyed only after the new object has been read.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicUsageMask, ObjectType, SecretDataType};

let parts = ["part-1", "part-3"];
let joined = client
    .join_split_key(ObjectType::SecretData, parts)
    .with(|request| request.secret_data_type = Some(SecretDataType::Password.into()))
    .name("recovery-password")
    .cryptographic_usage_mask(CryptographicUsageMask::DERIVE_KEY)
    .send()?
    .unique_identifier;

let secret = client.get(&joined).send()?;
if secret.object.key_bytes().is_none_or(|bytes| bytes.is_empty()) {
    return Err("the joined secret is empty".into());
}
for part in parts {
    client.destroy(part).send()?;
}
```

Destroy all the parts, the ones not used here too, if nobody has to rebuild
the secret again. Keep them if they are the backup of the secret.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | **Required.** *Object Type* to create from the parts. |
| `unique_identifiers` | `Vec<Identifier>` | *Unique Identifier* of each part to join; at least the threshold. |
| `secret_data_type` | `Option<Enumerated<SecretDataType>>` | *Secret Data Type*, when the parts form secret data. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* of the new object. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
