# Discover Versions (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.discover_versions` |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

This prints the versions of KMIP that the server has.

```rust
let answer = client.discover_versions().send()?;
for version in &answer.protocol_versions {
    println!("{version}");
}
```

## Advanced example

With a list of versions in the request, the server answers with those of the
list that it also has. This chooses the first one that both accept, and
connects again with only that version.

```rust
use kmipkit::protocol::operations::ProtocolVersion;
use kmipkit::{Client, Version};

// What this program was tested with, the best first.
let accepted = [Version::V3_0, Version::V2_1];
let answer = client
    .discover_versions()
    .with(|request| {
        request.protocol_versions = accepted.map(ProtocolVersion::from).to_vec();
    })
    .send()?;
let version = answer
    .protocol_versions
    .iter()
    .find_map(|version| version.supported().filter(|found| accepted.contains(found)))
    .ok_or("the server has no version that this program accepts")?;

let mut client = Client::builder(host).tls(tls).version(version).connect()?;
println!("using KMIP {}", client.version());
```

The client does this by itself when it connects: `.versions([...])` on the
builder limits what it may choose.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `Vec<ProtocolVersion>` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. |

## The response

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `Vec<ProtocolVersion>` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
