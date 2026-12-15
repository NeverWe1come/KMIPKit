# Set Endpoint Role, sent by the server (C++)

<!-- generated: about -->

Part of the [C++ guide](../../../cpp.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

When the server sends *Set Endpoint Role* (`Client`), `serve()` automatically ends and returns `ServeEnd::RoleReturned`:

```cpp
kmipkit::Handler handler{};
handler.on_notify = [](const kmipkit::NotifyRequest& req) {
    std::cout << "Received notify for " << req.unique_identifier.text << '\n';
};

auto end = client.serve(handler);
if (end == kmipkit::ServeEnd::RolesRestored) {
    std::cout << "Server returned client role\n";
}
```

## Advanced example

Accept a server connection on a `Listener` and observe when the server concludes role exchange:

```cpp
kmipkit::Handler handler{};
handler.on_message = [](kmipkit::spec::Operation op) {
    if (op == kmipkit::spec::Operation::SetEndpointRole) {
        std::cout << "Server changed endpoint role\n";
    }
};

auto conn = listener.accept();
auto end = conn.serve(handler);
(void)end;
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `spec::EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `spec::EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
