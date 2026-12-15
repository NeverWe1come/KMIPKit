# Ping (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Verify that a KMIP 2.1+ server is reachable and answering requests:

```cpp
kmipkit::PingRequest req{};
(void)client.ping(req);
```

## Advanced example

Run a health check with a tight per-call timeout using `CallOptions`:

```cpp
kmipkit::PingRequest req{};
kmipkit::CallOptions call{};
call.exchange_timeout = std::chrono::milliseconds(1000);
(void)client.send(req, call);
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
