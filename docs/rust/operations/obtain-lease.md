# Obtain Lease (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.obtain_lease` |
| Request | `ObtainLeaseRequest` |
| Response | `ObtainLeaseResponse` |

<!-- /generated -->

## Basic example

This says for how long the program may use its copy of a key before it has to
ask again.

```rust
let lease = client.obtain_lease(&key).send()?;
println!("use the copy for {} seconds", lease.lease_time);
println!("last change: {} (seconds since 1970)", lease.last_change_date);
```

## Advanced example

A program that keeps a copy of a key asks for a new lease when the old one
ends. It reads the key again only if the *Last Change Date* is not the one it
knew.

```rust
use std::time::{Duration, Instant};

use kmipkit::protocol::Identifier;
use kmipkit::protocol::objects::ManagedObject;

struct CachedKey {
    id: Identifier,
    copy: Option<(ManagedObject, i64)>, // and its Last Change Date
    lease_end: Instant,
}

impl CachedKey {
    fn object(&mut self, client: &mut Client) -> Result<&ManagedObject, Box<dyn std::error::Error>> {
        if self.copy.is_none() || Instant::now() >= self.lease_end {
            let asked = Instant::now(); // before asking: the lease may run from then
            let old = self.copy.take(); // without a lease, the copy is not used
            let lease = client.obtain_lease(&self.id).send()?;
            let copy = match old.filter(|(_, changed)| *changed == lease.last_change_date) {
                Some(copy) => copy,
                None => (client.get(&self.id).send()?.object, lease.last_change_date),
            };
            // 0 is no limit: this still looks for changes once an hour.
            let seconds = if lease.lease_time == 0 { 3600 } else { lease.lease_time };
            self.lease_end = asked + Duration::from_secs(seconds.into());
            if Instant::now() >= self.lease_end {
                return Err("the lease ended before the key arrived".into());
            }
            self.copy = Some(copy);
        }
        let (object, _) = self.copy.as_ref().ok_or("there is no copy")?;
        Ok(object)
    }
}

let mut cached = CachedKey { id: key, copy: None, lease_end: Instant::now() };
let object = cached.object(&mut client)?;    // asks the server only when it has to
println!("{:?}", object.object_type());
```

If the server refuses the lease, `object` returns the error and the copy is
gone.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to lease. `None`, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |
| `lease_time` | `u32` | *Lease Time*: how long the client may use the object, in seconds. |
| `last_change_date` | `i64` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
