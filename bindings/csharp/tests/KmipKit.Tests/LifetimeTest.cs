#nullable enable

using System;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>What is lost is freed, and closing what others still use neither waits for ever nor breaks them.</summary>
public sealed class LifetimeTest
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    /// <summary>Runs <paramref name="work"/> in another thread, which a deadlock would leave waiting.</summary>
    private static async Task InTime(Action work) => await Task.Factory
        .StartNew(work, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)
        .WaitAsync(Limit);

    /// <summary>Its trace function is registered until the native handle that has it is freed.</summary>
    private sealed class Marker
    {
        private int _events;

        internal void On(Event e) => Interlocked.Increment(ref _events);
    }

    [Fact]
    public void WhatIsLostIsFreedWithItsChildren()
    {
        var server = TestServer.Get();
        WeakReference[] lost = [Client_(server), Pool_(server), AsyncPool_(server)];
        Listener_(server);
        for (int i = 0; i < 100 && Array.Exists(lost, one => one.IsAlive); i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            Thread.Sleep(20);
        }
        Assert.All(lost, one => Assert.False(one.IsAlive, "a native handle was not freed"));
        using var again = Client.Connect(server.Options());
        Assert.Equal(KmipVersion.V2_1, again.Version);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Client_(TestServer server)
    {
        var marker = new Marker();
        var client = Client.Connect(server.Options().WithTrace(marker.On));
        client.Batch().Add(new GetRequest().WithUniqueIdentifier("x"));
        return new WeakReference(marker);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Pool_(TestServer server)
    {
        var marker = new Marker();
        var pool = Pool.Open(server.Options().WithTrace(marker.On), 1);
        Assert.Equal(KmipVersion.V2_1, pool.Get().Version);
        return new WeakReference(marker);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference AsyncPool_(TestServer server)
    {
        var marker = new Marker();
        var pool = AsyncPool.Open(server.Options().WithTrace(marker.On), 1);
        pool.Batch().Add(new GetRequest().WithUniqueIdentifier("x"));
        return new WeakReference(marker);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Listener_(TestServer server) => Assert.True(Listener.Bind(Listening(server)).Port > 0);

    private static ListenerOptions Listening(TestServer server) => new ListenerOptions("127.0.0.1:0")
        .WithCertificateFile(server.FilePath("server.pem"))
        .WithKeyFile(server.FilePath("server.key"))
        .WithInsecureAcceptAnyone();

    [Fact]
    public async Task APoolClosesTheClientsItLent()
    {
        var pool = Pool.Open(TestServer.Get().Options().WithPoolWait(Limit), 1);
        Client lent = pool.Get();
        // These wait for the client lent, which closing the pool gives back: each ends, though nobody disposes what the
        // one before was given.
        var waiting = Enumerable.Range(0, 3).Select(_ => Task.Factory.StartNew(
            pool.Get, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
        await Task.Delay(300);
        await InTime(pool.Dispose);
        Assert.True(pool.IsClosed);
        Assert.True(lent.IsClosed);
        foreach (Task<Client> one in waiting)
        {
            await Assert.ThrowsAsync<ObjectDisposedException>(() => one.WaitAsync(Limit));
        }
        Assert.Throws<ObjectDisposedException>(() => lent.Ping(new PingRequest()));
        Assert.Throws<ObjectDisposedException>(() => pool.Get());
        lent.Dispose();
    }

    [Fact]
    public void ACallbackCannotCloseThePoolOfItsCall()
    {
        Pool? pool = null;
        Exception? refused = null;
        string? shown = null;
        void Trace(Event e)
        {
            shown = pool?.ToString();
            refused = pool is null ? null : Record.Exception(pool.Dispose);
        }

        using (pool = Pool.Open(TestServer.Get().Options().WithTrace(Trace), 1))
        {
            using Client client = pool.Get();
            client.DiscoverVersions(new DiscoverVersionsRequest());
            Assert.IsType<InvalidOperationException>(refused);
            Assert.False(pool.IsClosed);
        }

        // While the pool connects, which nothing listens for, to lend a client.
        using (pool = Pool.Open(new ClientOptions("127.0.0.1").WithPort(1).WithTrace(Trace)
            .WithConnectRetry(Retry.Of(2, TimeSpan.FromMilliseconds(1))), 1))
        {
            Assert.Throws<KmipLibraryException>(() => pool.Get());
            Assert.Equal("Pool[in a call]", shown);
            Assert.IsType<InvalidOperationException>(refused);
            Assert.False(pool.IsClosed);
        }
    }

    [Fact]
    public async Task ABatchDoesNotHoldItsClientNorItsPool()
    {
        var client = Client.Connect(TestServer.Get().Options());
        using var batch = client.Batch();
        batch.Add(new PingRequest());
        await InTime(client.Dispose);
        Assert.Throws<ObjectDisposedException>(() => batch.Send());

        var pool = AsyncPool.Open(TestServer.Get().Options(), 1);
        using var asynchronous = pool.Batch();
        asynchronous.Add(new PingRequest());
        await InTime(pool.Dispose);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => asynchronous.SendAsync());
    }

    [Fact]
    public async Task AListenerDoesNotHoldItsConnections()
    {
        var server = TestServer.Get();
        var listener = Listener.Bind(Listening(server));
        var connecting = Task.Run(() => Client.Connect(
            server.Options().WithPort(listener.Port).WithVersions(KmipVersion.V2_1)));
        using Connection connection = listener.Accept();
        using Client client = await connecting.WaitAsync(Limit);
        await InTime(listener.Dispose);
        Assert.True(listener.IsClosed);
        Assert.False(connection.IsClosed);
        Assert.NotNull(connection.Peer);
    }

    /// <summary>An asynchronous pool is closed by any function but those an asynchronous pool calls.</summary>
    [Fact]
    public async Task OnlyWhatCouldWaitForItselfCannotCloseAnAsyncPool()
    {
        ClientOptions options = TestServer.Get().Options();
        AsyncPool unrelated = AsyncPool.Open(options, 1);
        var thrown = new System.Collections.Concurrent.ConcurrentQueue<Exception?>();
        using (Client client = Client.Connect(options))
        {
            client.SetTrace(_ => thrown.Enqueue(Record.Exception(unrelated.Dispose)));
            await InTime(() => client.Query(new QueryRequest()));
        }
        Assert.NotEmpty(thrown);
        Assert.All(thrown, Assert.Null);
        Assert.True(unrelated.IsClosed);

        // The hook of its own, given when it is opened or later: on this thread, then on the library's.
        thrown.Clear();
        AsyncPool? pool = null;
        Func<Item, Verdict> hook = _ =>
        {
            if (Volatile.Read(ref pool) is { } open)
            {
                thrown.Enqueue(Record.Exception(open.Dispose));
                thrown.Enqueue(Record.Exception(() => { open.DisposeAsync(); }));
            }
            return Verdict.Send();
        };
        pool = AsyncPool.Open(TestServer.Get().Options().WithRequestHook(hook), 1);
        for (int given = 0; given < 2; given++)
        {
            await InTime(() => pool.ValidateRequest(new QueryRequest()));
            await InTime(() => pool.PreviewRequest(new QueryRequest()));
            await pool.QueryAsync(new QueryRequest()).WaitAsync(Limit);
            pool.SetRequestHook(hook);
        }
        Assert.Equal(12, thrown.Count);
        Assert.All(thrown, refused => Assert.IsType<InvalidOperationException>(refused));
        await InTime(pool.Dispose);
    }

    [Fact]
    public async Task AnAsyncPoolIsNotClosedFromItsOwnThread()
    {
        AsyncPool? pool = null;
        var refused = new TaskCompletionSource<(Exception?, Exception?)>();
        pool = AsyncPool.Open(TestServer.Get().Options().WithTrace(_ =>
        {
            if (Volatile.Read(ref pool) is { } open)
            {
                refused.TrySetResult((Record.Exception(open.Dispose), Record.Exception(() => { open.DisposeAsync(); })));
            }
        }), 1);
        await Record.ExceptionAsync(() => pool.PingAsync(new PingRequest()).WaitAsync(Limit));
        var (now, later) = await refused.Task.WaitAsync(Limit);
        Assert.IsType<InvalidOperationException>(now);
        Assert.IsType<InvalidOperationException>(later);
        await InTime(pool.Dispose);
    }
}
