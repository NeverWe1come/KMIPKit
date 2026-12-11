# Ping (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.ping` |
| Request | `PingRequest` |
| Response | `PingResponse` |

<!-- /generated -->

## Basic example

This checks that the server answers.

```rust
client.ping().send()?;
println!("the server answers");
```

## Advanced example

A health check must end soon, and must tell a server that does not answer from
one that answers with an error. The time limit belongs to the client, so the
check has a client of its own.

```rust
use std::time::Duration;

use kmipkit::Client;
use kmipkit::client::Retry;

let limit = Some(Duration::from_secs(2));
let health = Client::builder(host)
    .tls(tls)
    .connect_timeout(limit)
    .timeout(limit)
    .exchange_timeout(limit)
    .retry(Retry::never())
    .connect()
    .and_then(|mut client| client.ping().send());
match health {
    Ok(_) => println!("healthy"),
    Err(error) if error.is_server() => println!("it answers, with an error: {error}"),
    Err(error) if error.is_connection_failure() => println!("no answer: {error}"),
    Err(error) => println!("something else is wrong: {error}"),
}
```

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->
