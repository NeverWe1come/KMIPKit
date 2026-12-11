# Notify, sent by the server (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../../rust.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `NotifyRequest` |
| Response | `NotifyResponse` |

<!-- /generated -->

## Basic example

This prints what changed in the objects of the server.

```rust
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::spec::ResultReason;

struct Printer;

impl Handler for Printer {
    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        println!("{} changed", notification.unique_identifier);
        for attribute in notification.attributes.iter().flatten() {
            println!("  now {attribute:?}");
        }
        for reference in &notification.deleted_attributes {
            println!("  deleted {reference:?}");
        }
        Ok(())
    }

    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Err(Refusal::new(ResultReason::PermissionDenied, "this client takes no objects"))
    }
}

client.serve(&mut Printer)?;
```

## Advanced example

A program that keeps copies of keys uses the notification to drop the copy. The
next time that it needs the key, it reads it from the server again. The handler
does not read it: while it runs, the connection belongs to the server.

```rust
use std::collections::HashMap;

use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{End, Handler, Refusal};
use kmipkit::spec::ResultReason;

#[derive(Default)]
struct Cache {
    keys: HashMap<String, ManagedObject>,
}

impl Cache {
    fn get(&mut self, client: &mut Client, id: &str) -> Result<&ManagedObject, kmipkit::Error> {
        if !self.keys.contains_key(id) {
            let got = client.get(id).send()?;
            self.keys.insert(id.to_string(), got.object);
        }
        Ok(&self.keys[id])
    }
}

impl Handler for Cache {
    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        self.keys.remove(&notification.unique_identifier.to_string());
        Ok(())
    }

    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Err(Refusal::new(ResultReason::PermissionDenied, "this client takes no objects"))
    }
}

let mut cache = Cache::default();
cache.get(&mut client, "key-1")?;
if client.serve(&mut cache)? == End::RolesRestored {
    let key = cache.get(&mut client, "key-1")?;    // read again if it changed
    println!("{:?}", key.object_type());
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* of the object. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `deleted_attributes` | `Vec<AttributeReference>` | *Attribute Reference*, once for each attribute that was deleted. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
