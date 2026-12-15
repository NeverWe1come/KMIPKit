# Log (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

Write an audit entry into the KMIP server's log:

```cpp
kmipkit::LogRequest req{};
req.log_message = "Key rotation completed for billing service";
(void)client.log(req);
```

## Advanced example

Include a log message inside a `Batch` alongside the key lifecycle operation it records:

```cpp
auto batch = client.batch();
auto r_act = batch.add_activate(kmipkit::ActivateRequest{.unique_identifier = kmipkit::Id::of(key)});
auto r_log = batch.add_log(kmipkit::LogRequest{.log_message = "Activated key in batch"});
auto results = batch.send();
(void)results.get(r_act);
(void)results.get(r_log);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `log_message` | `std::string` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
