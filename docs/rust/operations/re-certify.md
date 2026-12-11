# Re-certify (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_certify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

This makes a new certificate for the same key, with the same subject.

```rust
let renewed = client.re_certify(&certificate).send()?;
println!("old certificate: {certificate}");
println!("new certificate: {}", renewed.unique_identifier);
```

## Advanced example

Here the new certificate becomes active one day after it is made, so that there
is time to install it. Then, from any old certificate, this follows the links
until the one that has no replacement: that is the newest.

```rust
use kmipkit::protocol::attributes::{Attribute, Link};
use kmipkit::spec::LinkType;

const ONE_DAY: u32 = 24 * 60 * 60;
client
    .re_certify(&certificate)
    .with(|request| request.offset = Some(ONE_DAY))
    .send()?;

// A Link in KMIP 2.x, a Replacement Object Link in 3.0: Link says which.
let replaced = LinkType::ReplacementObjectLink;
let tag = Link::tag(replaced, client.version()).ok_or("no such link")?;
let mut current = certificate;
loop {
    let attributes = client.get_attributes(&current).attribute(tag).send()?.attributes;
    let next = attributes
        .iter()
        .filter_map(Attribute::as_link)
        .find(|link| link.link_type == replaced);
    match next {
        Some(newer) => current = newer.linked_object,
        None => break,
    }
}
println!("the newest certificate is {current}");
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the certificate to renew. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `certificate_request_unique_identifier` | `Option<Identifier>` | *Certificate Request Unique Identifier* of a certificate request object. |
| `certificate_request_type` | `Option<Enumerated<CertificateRequestType>>` | *Certificate Request Type*, if the request carries a certificate request. |
| `certificate_request_value` | `Option<Vec<u8>>` | *Certificate Request Value*: the certificate request. |
| `offset` | `Option<u32>` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
