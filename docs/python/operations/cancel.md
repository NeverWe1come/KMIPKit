# Cancel (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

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

Stops a request that the server has not finished. `correlation_value` came
with the [`Pending`](poll.md) of that request.

```python
from kmipkit import value_name
from kmipkit.constants import CancellationResult, Tag


def cancel(correlation_value: bytes) -> bool:
    answer = client.cancel(asynchronous_correlation_value=correlation_value)
    print(value_name(Tag.CANCELLATION_RESULT, answer.cancellation_result))
    return answer.cancellation_result == CancellationResult.CANCELED
```

## Advanced example

Cancels the creation of a key and does not leave a key behind. If the
cancellation came too late, the answer of the request is read with *Poll*
and the key is destroyed.

```python
from kmipkit import Pending, RevocationReason, ServerError
from kmipkit.constants import CancellationResult, RevocationReasonCode, Tag


def cancel_creation(correlation_value: bytes) -> str:
    answer = client.cancel(asynchronous_correlation_value=correlation_value)
    result = answer.cancellation_result
    if result == CancellationResult.CANCELED:
        return "cancelled: no key was made"
    if result == CancellationResult.UNAVAILABLE:
        return "the server does not know this request any more"
    if result == CancellationResult.FAILED:
        return "the cancellation failed: ask again later"
    if result == CancellationResult.UNABLE_TO_CANCEL:
        return "it cannot be stopped: wait for it with Poll"

    # Completed: it finished before the Cancel arrived.
    try:
        done = client.poll(asynchronous_correlation_value=correlation_value)
    except Pending:
        return "not finished yet: ask again later"
    except ServerError as refused:
        return f"the creation had failed: {refused.message}"
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "not needed")
    for field in done.fields or ():
        if field.tag == Tag.UNIQUE_IDENTIFIER:
            client.retire(field.get_text() or "", reason.to_item())
            return f"made too late, and destroyed: {field.get_text()}"
    return "completed, with no key in the answer"
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Bytes \| None` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `bytes` | *Asynchronous Correlation Value* of the request. |
| `cancellation_result` | `int` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
