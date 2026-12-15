# Answering the server

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/listener.cpp`](../../bindings/cpp/examples/listener.cpp).

KMIP defines five server-to-client operations: *Put*, *Notify*, *Query*,
*Discover Versions*, and *Set Endpoint Role*. A C++ program populates a
`kmipkit::Handler` struct and either accepts incoming TLS/HTTPS connections
with `kmipkit::Listener` or swaps roles on an existing client connection with
`client.serve(handler)`.

## Configuring a `Handler`

Set the callback functions on `kmipkit::Handler`. Return normally to accept, or
throw `kmipkit::Refusal(reason, message)` to send a KMIP refusal back to the
server:

```cpp
kmipkit::Handler handler{};
handler.on_put = [](const kmipkit::PutRequest& req) {
    if (req.unique_identifier.empty()) {
        throw kmipkit::Refusal(
            kmipkit::spec::ResultReason::InvalidField,
            "unique_identifier is required");
    }
    // Store req.object under req.unique_identifier
};
handler.on_notify = [](const kmipkit::NotifyRequest& req) {
    // React to updated attributes on req.unique_identifier
    (void)req;
};
```

If `on_query` is left unset, the library answers *Query* and *Discover Versions*
with its built-in capabilities automatically.

## Listening for server connections

`kmipkit::Listener::bind` opens a TLS/HTTPS listening socket. Call `accept()` to
receive a `kmipkit::Connection`, then `connection.serve(handler)`:

```cpp
kmipkit::ListenerOptions lopts{};
lopts.address = "127.0.0.1:0";
lopts.certificate_file = "/etc/kms/listener.pem";
lopts.key_file = "/etc/kms/listener.key";
lopts.ca_file = "/etc/kms/ca.pem";

auto listener = kmipkit::Listener::bind(lopts);
std::cout << "Listening on port " << listener.port() << '\n';

auto conn = listener.accept();
auto end = conn.serve(handler);
```

## Answering on the client's connection

When a KMIP server expects to initiate operations on an already-open client
connection, send *Set Endpoint Role* (`Server`) and call `client.serve(handler)`
to dispatch incoming server requests until the server returns the role or closes
the connection.

## Stopping

Call `listener.close()` from another thread to interrupt a blocked `accept()`
(which throws `kmipkit::ListenerClosedError`) and release the listening socket.
