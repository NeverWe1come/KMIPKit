# Poll (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

A request sent with an *Asynchronous Indicator* may be answered with an
*Asynchronous Correlation Value* instead of a result. *Poll* asks for
that result: it is pending, or it is the answer the request would have
had.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.poll` |
| Request | `PollRequest` |
| Response | `PollResponse` |

<!-- /generated -->

## Basic example

Poll for the completion of an asynchronous request using its correlation value:

```cpp
kmipkit::PollRequest req{};
req.asynchronous_correlation_value = correlation_value;
auto res = client.poll(req);
std::cout << "Returned " << res.fields.size() << " payload field(s)\n";
```

## Advanced example

Loop while the server continues to report `PendingError` until the asynchronous result arrives:

```cpp
kmipkit::PollRequest req{};
req.asynchronous_correlation_value = correlation_value;

for (int attempt = 0; attempt < 5; ++attempt) {
    try {
        auto res = client.poll(req);
        std::cout << "Completed with " << res.fields.size() << " field(s)\n";
        break;
    } catch (const kmipkit::PendingError&) {
        // Wait before polling again
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `std::vector<std::uint8_t>` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `std::vector<Item>` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **The value is of no use twice**: once the result is given, the server forgets it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
