# Process (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Ask a KMIP 2.1+ server to execute a deferred asynchronous request immediately:

```cpp
kmipkit::ProcessRequest req{};
req.asynchronous_correlation_value = correlation_value;
auto res = client.process(req);
```

## Advanced example

Trigger *Process* and then collect the result with *Poll* if the server returns a correlation value:

```cpp
kmipkit::ProcessRequest proc{};
proc.asynchronous_correlation_value = correlation_value;
auto proc_res = client.process(proc);

kmipkit::PollRequest poll{};
poll.asynchronous_correlation_value =
    proc_res.asynchronous_correlation_value.value_or(correlation_value);
auto polled = client.poll(poll);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `std::vector<std::uint8_t>` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
