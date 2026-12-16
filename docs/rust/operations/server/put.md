# Put, sent by the server (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../../rust.md): [every operation](../../operations.md).

The server sends a key, a certificate or another object without being
asked: a new one, or one that takes the place of another (*Put
Function*). The client answers that it has it, with nothing else, or
refuses it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `PutRequest` |
| Response | `PutResponse` |

<!-- /generated -->

## Basic example

A handler receives each object that the server sends. `Ok(())` tells the server
that the client has it.

```rust
use kmipkit::protocol::Identifier;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};

#[derive(Default)]
struct Received {
    objects: Vec<(Identifier, ManagedObject)>,
}

impl Handler for Received {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        println!("{}: {}", put.unique_identifier, put.put_function);
        self.objects.push((put.unique_identifier, put.object));
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }
}

client.serve(&mut Received::default())?;
```

A program that the server connects to uses the same handler with a
[listener](../../server-requests.md#running-a-listener).

## Advanced example

This keeps symmetric keys, refuses any other object, and takes out the key that
the new one replaces. It answers only after the key is stored: if it answered
before and then failed, the server would believe that the client has the key.

```rust
use std::collections::HashMap;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::spec::{PutFunction, ResultReason};

#[derive(Default)]
struct KeyStore {
    keys: HashMap<String, ManagedObject>,
}

/// The text of an identifier: KMIP has others (an index), which are not names.
fn text(id: Option<Identifier>) -> Result<String, Refusal> {
    match id {
        Some(Identifier::Id(text)) => Ok(text),
        _ => Err(Refusal::new(ResultReason::InvalidField, "an identifier is not a text")),
    }
}

impl Handler for KeyStore {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        if !matches!(put.object, ManagedObject::SymmetricKey(_)) {
            return Err(Refusal::new(ResultReason::InvalidObjectType, "only symmetric keys"));
        }
        let id = text(Some(put.unique_identifier))?;
        let replaced = if put.put_function == PutFunction::Replace {
            Some(text(put.replaced_unique_identifier)?)
        } else {
            None
        };
        // First the new key, then the old one: there is always one to use.
        self.keys.insert(id.clone(), put.object);
        if let Some(old) = replaced.filter(|old| *old != id) {
            self.keys.remove(&old);
        }
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }
}

let mut store = KeyStore::default();
client.serve(&mut store)?;
println!("{} keys", store.keys.len());
```

The server reads the *Result Reason* and the text of each `Refusal`. A store
that writes to disk must also return a `Refusal` when the write fails.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* of the object. |
| `put_function` | `Enumerated<PutFunction>` | **Required.** *Put Function*: whether the object is new or replaces another. |
| `replaced_unique_identifier` | `Option<Identifier>` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `object` | `ManagedObject` | **Required.** The object. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
