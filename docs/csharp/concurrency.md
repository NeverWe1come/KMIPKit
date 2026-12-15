# Threads, pools and tasks

Part of the [C# guide](../csharp.md). What can be shared across threads, what
blocks, and the three ways to talk to a KMIP server concurrently.

| You have | Use | A request |
|---|---|---|
| One thread / sequential code | `Client` | blocks the calling thread until the answer arrives. |
| Dedicated worker threads | `Pool`: borrow a `Client`, use it, dispose it to return | blocks the calling thread. |
| `async`/`await`, ASP.NET Core, high concurrency | `AsyncPool`: returns `Task<T>` without blocking threads | blocks no .NET thread. |

Reconnection and retry rules are identical across all three:
[connections.md](../connections.md).

## One client, one connection

A `Client` holds one connection and runs one request at a time, guarded by an
internal `HandleLock`. Two threads sharing a single `Client` will not corrupt
state — they wait in turn. Sharing one `Client` is therefore safe but serial;
for parallel requests, use `Pool` or `AsyncPool`.

Thread-safety of every type in the binding:

| Type | Concurrent use from multiple threads |
|---|---|
| `Client` | Safe; serialized one call at a time. `SetSettings`, `AddCredential`, `SetTrace`, etc. wait their turn and apply to subsequent calls. |
| `Pool`, `AsyncPool` | Thread-safe by design. |
| `Batch` | Synchronized internally, but intended to be built and sent by one caller at a time. |
| `ClientOptions`, `ListenerOptions`, `Call`, `Handler`, `*Request`, `Attributes` | Plain mutable objects with no lock. Configure on one thread; once no longer mutated, safe to pass across calls. |
| `*Response`, `Item`, `Id`, `OperationData`, `Retry`, `Vendor`, `Event`, `Settings`, `Profile`, `DetectedProfile` | Immutable (byte-array properties return defensive clones). |
| `Listener`, `Connection` | One thread calls `Accept()`; each accepted `Connection` is served on its own thread ([answering the server](server-requests.md#more-than-one-server-at-a-time)). |

## A request cannot be interrupted

A thread blocked inside a synchronous `Client` call or `Pool.Get()` is waiting
inside native code. `Dispose()` from another thread waits for the active call to
finish rather than aborting the socket. Bound waits with `ClientOptions.Timeout`
(30 s per read/write by default) and `ClientOptions.ExchangeTimeout` (120 s per
exchange by default) ([settings](settings.md#timeouts)). Do not configure
infinite timeouts in services that need bounded shutdown.

## Several threads: a pool

Program: [`PoolExample.cs`](../../bindings/csharp/examples/PoolExample.cs).

`Pool.Open(options, size)` manages up to `size` connections opened on demand:

```csharp
static Item[] FetchAll(ClientOptions options, IReadOnlyList<string> keys)
{
    using var pool = Pool.Open(options.WithPoolWait(TimeSpan.FromSeconds(5)), size: 4);
    var results = new Item[keys.Count];
    Parallel.For(0, keys.Count, i =>
    {
        using Client client = pool.Get(); // waits up to PoolWait; Dispose returns to pool
        results[i] = client.Get(keys[i]).Send().Object!;
    });
    return results;
}
```

- `pool.Get()` waits for an available connection; `pool.TryGet()` returns `null`
  immediately if all connections are busy. Exceeding `ClientOptions.PoolWait`
  throws `KmipLibraryException` with `ErrorKind.PoolTimeout`.
- Disposing a borrowed `Client` returns the connection to the pool without
  closing the TCP/TLS session.
- The first connection negotiates the KMIP version; subsequent connections reuse
  it without re-asking.
- A dropped connection reconnects automatically on its next use.
- Borrow a `Client` only for the duration of the KMIP work, never for the
  lifetime of a thread.
- Mutations on a lent `Client` (`SetSettings`, `AddCredential`, `AddVendor`,
  `SetTrace`, `SetRequestHook`, `SetUnreadableAttributes`) last only until the
  client is disposed back to the pool.
- `pool.Size` is the maximum capacity; `pool.Idle` is the number of currently
  open idle connections.
- `pool.Dispose()` closes the clients it lent, waiting for a call one of them is
  making, then the pool. Using such a client afterwards throws
  `ObjectDisposedException`; disposing it does nothing.

## Without blocking: the asynchronous pool

Program: [`AsyncPoolExample.cs`](../../bindings/csharp/examples/AsyncPoolExample.cs).

In `async`/`await` code (ASP.NET Core, background services, high fan-out),
prefer `AsyncPool` over `Pool` so you never block .NET thread-pool threads on
native I/O or wait locks.

All in-flight requests on an `AsyncPool` are multiplexed onto a single native
worker thread inside `kmipkit_c`. Every completion uses
`TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously)` so
`await` continuations resume on the .NET thread pool rather than blocking the
native worker thread.

`AsyncPool` implements `IAsyncOperations` (`CreateAsync`, `GetAsync`,
`EncryptAsync`..., each accepting an optional `CancellationToken`),
`IAsyncShortcuts` (all 24 shortcuts whose `.Send()` returns `Task<TResponse>`),
`Retire(...)`, `DetectProfileAsync(...)`, `SendRawAsync(...)`, `Batch()`,
`IDisposable`, and `IAsyncDisposable`:

```csharp
static async Task CreateManyAsync(ClientOptions options, CreateRequest request, CancellationToken ct)
{
    await using AsyncPool pool = await AsyncPool.OpenAsync(options, size: 4, ct);
    var tasks = new List<Task<string>>();
    for (int i = 0; i < 100; i++)
    {
        tasks.Add(CreateAndDestroyAsync(pool, request, ct));
    }
    await Task.WhenAll(tasks);
}

static async Task<string> CreateAndDestroyAsync(AsyncPool pool, CreateRequest request, CancellationToken ct)
{
    CreateResponse created = await pool.CreateAsync(request, ct);
    DestroyResponse destroyed = await pool.Destroy(created.UniqueIdentifier!).Send();
    return destroyed.UniqueIdentifier!.Text!;
}
```

- **Opening connects.** `AsyncPool.Open(options, size)` opens the first
  connection synchronously to negotiate the KMIP version. Use
  `await AsyncPool.OpenAsync(options, size, cancellationToken)` in async code so
  the initial handshake runs off the caller's thread.
- **Failures fault the returned `Task`.** Both server refusals
  (`KmipServerException`) and library errors (`KmipLibraryException`, including
  validation errors) fault the `Task`. `await` throws the `KmipException`
  directly. If you observe a task synchronously with `.Wait()` or `.Result`, use
  `KmipException.From(ex)` to unwrap single-inner `AggregateException`s. Calling
  a disposed pool faults the task with `ObjectDisposedException`.
- **`CancellationToken` behavior.** Passing an already-cancelled
  `CancellationToken` to `SendAsync`, `SendRawAsync`, `DetectProfileAsync`, or
  any `*Async` operation method returns a cancelled task immediately without
  sending anything. Once a request has been handed to the native worker thread,
  KMIP has no wire-level request cancellation; `Timeout` and `ExchangeTimeout`
  bound how long it can run. To stop waiting for it, while it goes on, use
  `task.WaitAsync(cancellationToken)`.
- **Batches.** `using var batch = pool.Batch();` creates a batch sent with
  `await batch.SendAsync()`.
- **Counters.** `pool.Version`, `pool.Size`, `pool.Idle`, and `pool.InFlight`.
- **Closing safely (`Dispose` / `DisposeAsync`).** `Dispose()` waits for all
  in-flight operations to finish, closes every connection, and stops the native
  worker thread. Use `await using` (`DisposeAsync()`) in async methods so
  shutdown does not block the caller's thread.
- **Avoiding deadlocks on the pool thread.** `AsyncPool.Dispose()` and
  `DisposeAsync()` throw `InvalidOperationException` if called from inside a
  callback of the library (for instance, the trace callback of the `AsyncPool`,
  which runs on the pool's native thread), preventing a self-deadlock.

## Which thread runs your callbacks

| Callback | Runs on |
|---|---|
| `ClientOptions.Trace` / `Client.SetTrace` on a `Client` or `Pool` | The thread calling the client. |
| `ClientOptions.Trace` on an `AsyncPool` | The native pool worker thread: must be fast, must not block, and must not dispose the pool. |
| A request hook (`ClientOptions.RequestHook`, `Client.SetRequestHook`) of a `Client` or `Pool` | The thread calling the client, before the request is sent. |
| A request hook of an `AsyncPool` | The native pool worker thread, with the same rules as its trace. |
| `ITransport.Exchange` / `Dispose` | The thread calling the client. |
| `Handler` callbacks (`OnPut`, `OnNotify`, `OnQuery`, `OnMessage`) | The thread calling `Serve` or `Kmip.Respond`. |
| `await` continuations on `AsyncPool` tasks | The .NET thread pool (`RunContinuationsAsynchronously`). |
| `ProbeOptions.Progress` | The thread calling `Probe.Run` or `Probe.Cleanup`. |

Rules for all callbacks invoked from native code are in
[safety](safety.md#functions-the-library-calls).
