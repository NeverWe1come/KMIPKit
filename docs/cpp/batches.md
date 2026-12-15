# Batches and asynchronous operations

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/batch.cpp`](../../bindings/cpp/examples/batch.cpp).

## Sending a batch

`client.batch()` collects multiple KMIP operations into a single KMIP request
message and returns typed `Receipt<Response>` handles whose results are
extracted from `BatchResults` after `send()`:

```cpp
using namespace kmipkit;

auto batch = client.batch();
batch.error_continuation(spec::BatchErrorContinuationOption::Continue);

CreateRequest create_req{};
create_req.object_type = spec::ObjectType::SymmetricKey;
create_req.attributes = Attributes{}
    .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256);

auto r_create = batch.add_create(create_req);
auto r_activate = batch.add_activate(ActivateRequest{
    .unique_identifier = Batch::id_placeholder(),
});
auto r_get = batch.add_get(GetRequest{
    .unique_identifier = Batch::id_placeholder(),
});

auto results = batch.send();
auto created = results.get(r_create);
auto activated = results.get(r_activate);
auto fetched = results.get(r_get);
```

Each `results.get(receipt)` returns the typed response or rethrows the specific
`kmipkit::Error` for that batch item if it failed while earlier or later items
succeeded under `BatchErrorContinuationOption::Continue`.

`batch.settings(...)`, `batch.call_options(...)` and `batch.asynchronous(...)`
add up: each keeps what the others said. Sending a batch empties it. One whose
client or pool is closed throws, and keeps its requests.

`Batch` can also be executed asynchronously via `async_pool.batch()` and
`batch.send_async(stop_token)`, returning `std::future<BatchResults>`.

## Asynchronous operations

When a server defers long-running operations (such as key generation or
approval-gated requests), say with `CallOptions::asynchronous` that it may answer later
(`Optional`), must (`Mandatory`) or must not (`Prohibited`):

```cpp
kmipkit::CallOptions call{};
call.asynchronous = kmipkit::spec::AsynchronousIndicator::Optional;

try {
    auto res = client.send(req, call);
    // The server did it at once
} catch (const kmipkit::PendingError& pending) {
    kmipkit::PollRequest poll_req{};
    poll_req.asynchronous_correlation_value = pending.correlation_value();
    auto polled = client.poll(poll_req);
}
```

Use `client.cancel(CancelRequest)` to abort a pending server-side operation,
`client.process(ProcessRequest)` to trigger immediate execution (KMIP 2.1+), or
`client.query_asynchronous_requests(...)` to list pending tasks.
