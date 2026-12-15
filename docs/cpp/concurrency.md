# Threads, pools and futures

Part of the [C++ guide](../cpp.md). Complete examples:
[`pool.cpp`](../../bindings/cpp/examples/pool.cpp) and
[`async_pool.cpp`](../../bindings/cpp/examples/async_pool.cpp).

A single `kmipkit::Client` owns one network connection and serializes calls
through an internal mutex. For concurrent throughput across multiple threads,
use `Pool` or `AsyncPool`.

## Thread-safe blocking `Pool`

`kmipkit::Pool` manages a bounded pool of `Client` connections. Any thread can
borrow a `Client` with `pool.get()` (or non-blocking `pool.try_get()`). The
borrowed `Client` automatically returns its connection to the pool when
destroyed or closed:

```cpp
using namespace kmipkit;

auto pool = Pool::open(client_options, /*size=*/8);

{
    auto client = pool.get();
    auto rng = client.rng_retrieve(RNGRetrieveRequest{.data_length = 32});
} // connection returned to pool here
```

Inspect capacity and idle connections with `pool.size()` and `pool.idle()`,
and close the pool early with `pool.close()`: it waits for the calls in
progress, and closes the clients still borrowed. `pool_wait` is how long
`get()` waits for a free connection; zero does not wait.

What is set on a borrowed client (`set_trace`, `set_request_hook`,
`add_credential`...) lasts until it is returned: the next one gets the pool's.

## Without blocking: the asynchronous pool

`kmipkit::AsyncPool` is backed by the asynchronous Tokio runtime inside
`kmipkit_c` (when `kmipkit::has_async()` is true) and exposes every KMIP
operation and all 24 fluent shortcuts returning `std::future<Response>`:

```cpp
using namespace kmipkit;

auto async_pool = AsyncPool::open(client_options, /*size=*/8);

auto f1 = async_pool.rng_retrieve(RNGRetrieveRequest{.data_length = 32});
auto f2 = async_pool.rng_retrieve(RNGRetrieveRequest{.data_length = 32});

auto r1 = f1.get();
auto r2 = f2.get();
```

`AsyncPool` also supports `send(req, call_opts, stop_token)`,
`send_raw(req, call_opts, stop_token)`, `batch()` + `send_async(stop_token)`,
`detect_profile(stop_token)`, and `retire(id, reason, state, stop_token)`.

A [request hook](request-hook.md) and a trace of an `AsyncPool` run on the
library's own thread: they must be quick and must not block, nor wait for a
future of the pool. Those of a `Client` or a `Pool` run on the thread that makes
the call.

### Cancellation

Pass a C++20 `std::stop_token` (from `std::stop_source`) to any `AsyncPool`
operation. It is looked at once, before sending: if it was stopped, the future
throws `TimeoutError` and nothing is sent. A call already sent is not
cancelled; bound it with an exchange timeout.

```cpp
std::stop_source stop;
stop.request_stop();
auto fut = async_pool.send(req, kmipkit::CallOptions{}, stop.get_token());
```
