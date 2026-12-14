#nullable enable

using System;
using System.Threading;

namespace KmipKit;

/// <summary>
/// A thread-safe pool of synchronous KMIP connections (<c>kmip_pool</c> in C), opened on demand.
/// Borrow a <see cref="Client"/> with <see cref="Get"/> or <see cref="TryGet"/> and dispose it to return it to the pool.
/// </summary>
public sealed class Pool : IDisposable
{
    private readonly HandleLock _lock;
    private nint _traceUser;

    private Pool(nint handle, nint traceUser)
    {
        _traceUser = traceUser;
        _lock = new HandleLock(
            handle,
            freed =>
            {
                Native.kmip_pool_free(freed);
                nint u = Interlocked.Exchange(ref _traceUser, 0);
                Upcalls.Unregister(u);
            },
            "pool");
    }

    ~Pool()
    {
        nint h = _lock.TryTakeForFinalizer();
        if (h != 0)
        {
            Native.kmip_pool_free(h);
            nint u = Interlocked.Exchange(ref _traceUser, 0);
            Upcalls.Unregister(u);
        }
    }

    /// <summary>Opens a pool of at most <paramref name="size"/> connections.</summary>
    public static unsafe Pool Open(ClientOptions options, int size)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (size < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(size), "pool size cannot be negative");
        }
        Library.EnsureLoaded();
        nint traceUser = options.Trace is null ? 0 : Upcalls.Register(options.Trace);
        try
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_new(options.Write(arena, traceUser), (nuint)size, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            return new Pool(*(nint*)outPtr, traceUser);
        }
        catch
        {
            Upcalls.Unregister(traceUser);
            throw;
        }
    }

    internal void ReleaseChild() => _lock.Release();

    /// <summary>Whether the pool has been closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>Maximum number of connections this pool may open.</summary>
    public int Size => _lock.Use(h => checked((int)Native.kmip_pool_size(h)));

    /// <summary>Number of currently open idle connections.</summary>
    public int Idle => _lock.Use(h => checked((int)Native.kmip_pool_idle(h)));

    /// <summary>Borrows a <see cref="Client"/> from the pool, waiting up to <see cref="ClientOptions.PoolWait"/>.</summary>
    public unsafe Client Get()
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_get(h, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            _lock.Hold();
            return Client.Lent(*(nint*)outPtr, this);
        });
    }

    /// <summary>Borrows a <see cref="Client"/> without waiting; returns null if all connections are busy.</summary>
    public unsafe Client? TryGet()
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_pool_try_get(h, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            nint clientPtr = *(nint*)outPtr;
            if (clientPtr == 0)
            {
                return null;
            }
            _lock.Hold();
            return Client.Lent(clientPtr, this);
        });
    }

    /// <summary>Closes the pool once all lent clients have been returned.</summary>
    public void Dispose()
    {
        _lock.Close();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsClosed)
        {
            return "Pool[closed]";
        }
        try
        {
            return $"Pool[size={Size}, idle={Idle}]";
        }
        catch (ObjectDisposedException)
        {
            return "Pool[closed]";
        }
    }
}
