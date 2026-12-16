# Cancel (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Cancel a pending asynchronous operation using the correlation value from `PendingError`:

```cpp
kmipkit::CancelRequest req{};
req.asynchronous_correlation_value = correlation_value;
auto res = client.cancel(req);
```

## Advanced example

Check whether the server actually cancelled the operation or had already finished it:

```cpp
kmipkit::CancelRequest req{};
req.asynchronous_correlation_value = correlation_value;
auto res = client.cancel(req);
if (res.cancellation_result == kmipkit::spec::CancellationResult::Canceled) {
    std::cout << "Pending request cancelled\n";
} else if (res.cancellation_result == kmipkit::spec::CancellationResult::Completed) {
    kmipkit::PollRequest poll{};
    poll.asynchronous_correlation_value = res.asynchronous_correlation_value;
    (void)client.poll(poll);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `std::vector<std::uint8_t>` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `std::vector<std::uint8_t>` | *Asynchronous Correlation Value* of the request. |
| `cancellation_result` | `spec::CancellationResult` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
