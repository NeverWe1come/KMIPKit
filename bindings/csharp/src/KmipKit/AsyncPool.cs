#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit;

/// <summary>
/// A non-blocking pool of KMIP connections (<c>kmip_async_pool</c> in C) returning <see cref="Task{TResult}"/>.
/// All requests in flight advance on a single native worker thread; task continuations run asynchronously on the .NET thread pool.
/// </summary>
public sealed partial class AsyncPool : IAsyncOperations, IAsyncShortcuts, IDisposable, IAsyncDisposable
{
    private readonly HandleLock _lock;
    private nint _traceUser;
    private nint _hookUser;

    private AsyncPool(nint handle, nint traceUser, nint hookUser)
    {
        _traceUser = traceUser;
        _hookUser = hookUser;
        _lock = new HandleLock(
            handle,
            freed =>
            {
                Free(freed);
            },
            "asynchronous pool");
    }

    ~AsyncPool()
    {
        nint h = _lock.TryTakeForFinalizer(this);
        if (h != 0)
        {
            // Free on a background thread pool worker so the finalizer thread never blocks waiting for I/O.
            ThreadPool.UnsafeQueueUserWorkItem(_ => Free(h), null);
        }
    }

    private void Free(nint handle)
    {
        Native.kmip_async_pool_free(handle);
        Upcalls.Unregister(Interlocked.Exchange(ref _traceUser, 0));
        Upcalls.Unregister(Interlocked.Exchange(ref _hookUser, 0));
    }

    /// <summary>
    /// Opens an asynchronous pool of at most <paramref name="size"/> connections.
    /// Establishes the first connection to negotiate the KMIP version.
    /// </summary>
    public static unsafe AsyncPool Open(ClientOptions options, int size)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (size < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(size), "pool size cannot be negative");
        }
        Library.RequireAsync();
        nint traceUser = 0;
        nint hookUser = 0;
        try
        {
            traceUser = Upcalls.Register(options.Trace);
            hookUser = Upcalls.Register(options.RequestHook);
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_async_pool_new(options.Write(arena, traceUser, hookUser), (nuint)size, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            return new AsyncPool(*(nint*)outPtr, traceUser, hookUser);
        }
        catch
        {
            Upcalls.Unregister(traceUser);
            Upcalls.Unregister(hookUser);
            throw;
        }
    }

    /// <summary>Opens an asynchronous pool without blocking the caller's thread.</summary>
    public static Task<AsyncPool> OpenAsync(ClientOptions options, int size, CancellationToken cancellationToken = default) =>
        Task.Run(() => Open(options, size), cancellationToken);

    /// <summary>Whether the pool has been closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>The KMIP protocol version negotiated for this pool.</summary>
    public KmipVersion Version => _lock.Use(h => KmipVersionExtensions.FromNumber(Native.kmip_async_pool_version(h)));

    /// <summary>Maximum number of concurrent connections.</summary>
    public int Size => _lock.Use(h => checked((int)Native.kmip_async_pool_size(h)));

    /// <summary>Number of open idle connections.</summary>
    public int Idle => _lock.Use(h => checked((int)Native.kmip_async_pool_idle(h)));

    /// <summary>Number of requests and batches currently in flight.</summary>
    public int InFlight => _lock.Use(h => checked((int)Native.kmip_async_pool_in_flight(h)));

    /// <summary>Sends a request without blocking and returns a task for its response.</summary>
    public Task<TResponse> SendAsync<TResponse>(Request<TResponse> request, CancellationToken cancellationToken = default)
        where TResponse : Response =>
        SendAsync(request, null, cancellationToken);

    /// <summary>Sends a request with per-call overrides without blocking.</summary>
    public Task<TResponse> SendAsync<TResponse>(Request<TResponse> request, Call? call, CancellationToken cancellationToken = default)
        where TResponse : Response
    {
        ArgumentNullException.ThrowIfNull(request);
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<TResponse>(cancellationToken);
        }

        var tcs = new TaskCompletionSource<TResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        nint user = Upcalls.Register((Upcalls.CompletionHandler)((status, responsePtr, errorPtr) =>
        {
            try
            {
                if (status == 0)
                {
                    tcs.TrySetResult(request.ReadResponse(responsePtr));
                }
                else
                {
                    tcs.TrySetException(KmipException.Lent(status, errorPtr));
                }
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }));

        try
        {
            _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                uint status = Native.kmip_async_send_with(
                    h,
                    request.Operation,
                    request.Write(arena),
                    arena.WriteCall(call),
                    Upcalls.CompletionPtr,
                    user,
                    errPtr);
                KmipException.Check(status, errPtr);
            });
        }
        catch (Exception ex)
        {
            Upcalls.Unregister(user);
            tcs.TrySetException(ex);
        }

        return tcs.Task;
    }

    /// <summary>Sends a request without blocking and returns the raw decoded Response Payload <see cref="Item"/>.</summary>
    public Task<Item> SendRawAsync(Request request, Call? call = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<Item>(cancellationToken);
        }

        var tcs = new TaskCompletionSource<Item>(TaskCreationOptions.RunContinuationsAsynchronously);
        nint user = Upcalls.Register((Upcalls.CompletionHandler)((status, payloadPtr, errorPtr) =>
        {
            try
            {
                if (status == 0)
                {
                    tcs.TrySetResult(Item.FromNative(payloadPtr));
                }
                else
                {
                    tcs.TrySetException(KmipException.Lent(status, errorPtr));
                }
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }));

        try
        {
            _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                uint status = Native.kmip_async_send_raw(
                    h,
                    request.Operation,
                    request.Write(arena),
                    arena.WriteCall(call),
                    Upcalls.CompletionPtr,
                    user,
                    errPtr);
                KmipException.Check(status, errPtr);
            });
        }
        catch (Exception ex)
        {
            Upcalls.Unregister(user);
            tcs.TrySetException(ex);
        }

        return tcs.Task;
    }

    /// <summary>Revokes the object if Active, then destroys it, asynchronously on a pooled connection.</summary>
    public RetireCall<Task<DestroyResponse>> Retire(string id, Item reason) =>
        new(SendRetireAsync, id, reason);

    /// <summary>Retires the object identified by a server-assigned text <see cref="Id"/>.</summary>
    public RetireCall<Task<DestroyResponse>> Retire(Id id, Item reason) =>
        Retire(Id.RequireServerText(id, nameof(Retire)), reason);

    private Task<DestroyResponse> SendRetireAsync(string id, Item reason, uint state)
    {
        var destroy = new DestroyRequest();
        var tcs = new TaskCompletionSource<DestroyResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        nint user = Upcalls.Register((Upcalls.CompletionHandler)((status, responsePtr, errorPtr) =>
        {
            try
            {
                if (status == 0)
                {
                    tcs.TrySetResult(destroy.ReadResponse(responsePtr));
                }
                else
                {
                    tcs.TrySetException(KmipException.Lent(status, errorPtr));
                }
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }));

        try
        {
            _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                uint status = Native.kmip_async_retire(
                    h,
                    arena.WriteText(id, "id"),
                    arena.WriteItem(reason),
                    state,
                    Upcalls.CompletionPtr,
                    user,
                    errPtr);
                KmipException.Check(status, errPtr);
            });
        }
        catch (Exception ex)
        {
            Upcalls.Unregister(user);
            tcs.TrySetException(ex);
        }

        return tcs.Task;
    }

    /// <summary>Queries the server for its identity and returns matching profiles asynchronously.</summary>
    public Task<DetectedProfile> DetectProfileAsync(CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<DetectedProfile>(cancellationToken);
        }

        var tcs = new TaskCompletionSource<DetectedProfile>(TaskCreationOptions.RunContinuationsAsynchronously);
        nint user = Upcalls.Register((Upcalls.CompletionHandler)((status, detectedPtr, errorPtr) =>
        {
            try
            {
                if (status == 0)
                {
                    tcs.TrySetResult(DetectedProfile.Read(detectedPtr));
                }
                else
                {
                    tcs.TrySetException(KmipException.Lent(status, errorPtr));
                }
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }));

        try
        {
            _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                uint status = Native.kmip_async_detect_profile(h, Upcalls.CompletionPtr, user, errPtr);
                KmipException.Check(status, errPtr);
            });
        }
        catch (Exception ex)
        {
            Upcalls.Unregister(user);
            tcs.TrySetException(ex);
        }

        return tcs.Task;
    }

    internal Task<BatchResults> SendBatchAsync(nint batchPtr, IReadOnlyList<Receipt> receipts, Action onTaken)
    {
        var tcs = new TaskCompletionSource<BatchResults>(TaskCreationOptions.RunContinuationsAsynchronously);
        nint user = Upcalls.Register((Upcalls.BatchCompletionHandler)((status, resultsPtr, errorPtr) =>
        {
            try
            {
                if (status == 0)
                {
                    tcs.TrySetResult(BatchResults.Read(resultsPtr, receipts));
                }
                else
                {
                    tcs.TrySetException(KmipException.Lent(status, errorPtr));
                }
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }));

        try
        {
            _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                KmipException.Check(
                    Native.kmip_async_batch_send(h, batchPtr, Upcalls.BatchCompletionPtr, user, errPtr),
                    errPtr);
                onTaken();
            });
        }
        catch (Exception ex)
        {
            Upcalls.Unregister(user);
            tcs.TrySetException(ex);
        }

        return tcs.Task;
    }

    /// <summary>Validates a request locally against the pool's KMIP version, vendors, and limits.</summary>
    public void ValidateRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_async_request_validate(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                errPtr);
            KmipException.Check(status, errPtr);
        });
    }

    /// <summary>Returns the redacted human-readable preview of the message that would be sent, without sending it.</summary>
    public unsafe string PreviewRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint textPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_async_request_preview(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                textPtr,
                errPtr);
            KmipException.Check(status, errPtr);
            return NativeRead.OwnedText(*(nint*)textPtr) ?? string.Empty;
        });
    }

    /// <summary>Starts a new empty <see cref="Batch"/> to send through this pool with <see cref="Batch.SendAsync"/>.</summary>
    public Batch Batch()
    {
        return _lock.Use(h =>
        {
            nint batchPtr = Native.kmip_async_batch_new(h);
            if (batchPtr == 0)
            {
                throw new InvalidOperationException("the library made no batch");
            }
            return new Batch(batchPtr, null, this);
        });
    }

    /// <summary>Waits for all in-flight operations to finish, closes all connections, and stops the worker thread.</summary>
    public void Dispose()
    {
        RefuseInCallback();
        _lock.Close();
        GC.SuppressFinalize(this);
    }

    /// <summary>The pool's own thread runs callbacks, and closing the pool waits for that thread.</summary>
    private static void RefuseInCallback()
    {
        if (Upcalls.IsInside)
        {
            throw new InvalidOperationException("an asynchronous pool cannot be closed from a callback of the library");
        }
    }

    /// <summary>Asynchronously waits for all in-flight operations to finish and closes the pool.</summary>
    public ValueTask DisposeAsync()
    {
        RefuseInCallback();
        return new(Task.Run(Dispose));
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsClosed)
        {
            return "AsyncPool[closed]";
        }
        try
        {
            return $"AsyncPool[{Version}, size={Size}, in flight={InFlight}]";
        }
        catch (ObjectDisposedException)
        {
            return "AsyncPool[closed]";
        }
        catch (InvalidOperationException)
        {
            return "AsyncPool[in a call]";
        }
    }
}
