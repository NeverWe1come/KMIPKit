# Cancel (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The answer has a *Cancellation Result*: *Canceled*, *Unable to Cancel*,
*Completed* (it was already done), *Failed* or *Unavailable* (the server
knows no such request).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.cancel` |
| Request | `CancelRequest` |
| Response | `CancelResponse` |

<!-- /generated -->

## Basic example

This stops a request that the server is still working on, and prints what
happened to it.

```rust
// `correlation_value` comes from `Error::Pending`.
let answer = client.cancel(correlation_value).send()?;
println!("{}", answer.cancellation_result);
```

## Advanced example

The answer to *Cancel* is not always that the request was canceled: it may have
finished first. This handles each result for a *Create* with a name, and looks
for the key if it may exist.

```rust
use kmipkit::protocol::Enumerated;
use kmipkit::spec::CancellationResult;

let name = "backups-2026";    // the Name given in the Create
let answer = client.cancel(correlation_value).send()?;
match answer.cancellation_result {
    Enumerated::Known(CancellationResult::Canceled) => println!("no key was made"),
    Enumerated::Known(CancellationResult::Failed) => println!("the Create had failed"),
    Enumerated::Known(CancellationResult::Completed) => {
        // It was too late: the key exists, and nobody wants it.
        for key in client.locate().name(name).send()?.unique_identifiers {
            client.destroy(&key).send()?;
            println!("{key} was made, and is now destroyed");
        }
    }
    Enumerated::Known(CancellationResult::UnableToCancel) => {
        println!("the server goes on; ask again with Poll");
    }
    // Unavailable, or a value of another version: look on the server.
    other => {
        let found = client.locate().name(name).send()?.unique_identifiers;
        println!("{other}: {} keys called {name}", found.len());
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Vec<u8>` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Vec<u8>` | *Asynchronous Correlation Value* of the request. |
| `cancellation_result` | `Enumerated<CancellationResult>` | *Cancellation Result*: whether it was cancelled. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
