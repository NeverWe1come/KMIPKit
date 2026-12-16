# Process (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The next *Poll* of that request will have its result, and not be
pending. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.process` |
| Request | `ProcessRequest` |
| Response | `ProcessResponse` |

<!-- /generated -->

## Basic example

This asks the server to finish a pending request now. The next *Poll* waits for
the result instead of answering that it is pending.

```rust
use kmipkit::protocol::operations::CreateResponse;

// `correlation_value` comes from the `Error::Pending` of a Create.
client.process(correlation_value.clone()).send()?;
let polled = client.poll(correlation_value).send()?;
let created: CreateResponse = polled.payload(client.version())?;
println!("created {}", created.unique_identifier);
```

## Advanced example

Before a program ends, this finishes every request of this client that is still
pending. One that fails does not stop the others.

```rust
let pending = client.query_asynchronous_requests().send()?.asynchronous_requests;
println!("{} requests to finish", pending.len());

let mut failed = 0;
for request in pending {
    let value = request.asynchronous_correlation_value;
    let finished = client
        .process(value.clone())
        .send()
        .and_then(|_| client.poll(value).send());
    match finished {
        Ok(_) => println!("{}: done", request.operation),
        Err(error) => {
            failed += 1;
            eprintln!("{}: {error}", request.operation);
        }
    }
}
if failed > 0 {
    return Err(format!("{failed} requests failed").into());
}
```

Each of these *Poll* requests may take as long as the operation itself. The
time limit of the client has to allow it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Vec<u8>` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Option<Vec<u8>>` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
