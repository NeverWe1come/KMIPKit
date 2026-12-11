# Encapsulate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

This makes a secret with the ML-KEM public key of another party. The secret
stays on the server, and the data is sent to the other party, which gets the
same secret from it.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::KemAlgorithm;

let ml_kem = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
let made = client.encapsulate(&public_key).parameters(ml_kem).send()?;
println!("the secret is {}", made.unique_identifier);    // keep it
std::fs::write("to-the-other-party.bin", &made.data[..])?;    // send it
```

## Advanced example

This is the whole exchange between two parties, each with its own server. Each
gets the same secret, and they confirm it with a code of a known text, without
showing the secret.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Client;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, KemAlgorithm, ValidityIndicator,
};

let mut alice = Client::builder("kms.alice.example").tls(tls.clone()).connect()?;
let mut bob = Client::builder("kms.bob.example").tls(tls).connect()?;

let ml_kem = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let secret_attributes = vec![
    Attribute::CryptographicUsageMask(
        CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY,
    ),
    Attribute::ActivationDate(now),
];

// Alice has the public key of Bob. She sends him `made.data`.
let made = alice
    .encapsulate(&public_key)
    .parameters(ml_kem.clone())
    .with(|request| request.attributes = Some(secret_attributes.clone()))
    .send()?;
let recovered = bob
    .decapsulate(&private_key, made.data)
    .parameters(ml_kem)
    .with(|request| request.attributes = Some(secret_attributes))
    .send()?;

// Alice sends a code made with the secret. Bob checks it with his.
let hmac = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
let code = alice.mac(&made.unique_identifier, b"ready").parameters(hmac.clone()).send()?;
let checked = bob
    .mac_verify(&recovered.unique_identifier, b"ready", code.mac_data.ok_or("no MAC")?)
    .parameters(hmac)
    .send()?;
if checked.validity_indicator != Some(ValidityIndicator::Valid.into()) {
    return Err("the two secrets are not the same".into());
}
```

The confirmation is needed: ML-KEM gives a different secret, and no error, when
the data was changed on its way.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new secret data. |
| `data` | `Secret<Vec<u8>>` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
