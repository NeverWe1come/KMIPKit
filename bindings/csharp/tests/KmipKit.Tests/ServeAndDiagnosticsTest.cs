#nullable enable

using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class ServeAndDiagnosticsTest
{
    [Fact]
    public async Task ListenerAcceptTimeoutAndDisposeInterruptWork()
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("client.pem"))
            .WithKeyFile(server.FilePath("client.key"))
            .WithCaFile(server.FilePath("ca.pem"))
            .WithAcceptTimeout(TimeSpan.FromMilliseconds(150)));

        Assert.True(listener.Port > 0);
        var timeoutEx = Assert.Throws<KmipLibraryException>(() => listener.Accept());
        Assert.Equal(ErrorKind.Timeout, timeoutEx.Kind);

        // Close from another thread while Accept() is waiting.
        using var listener2 = Listener.Bind(new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("client.pem"))
            .WithKeyFile(server.FilePath("client.key"))
            .WithCaFile(server.FilePath("ca.pem"))
            .WithAcceptTimeout(TimeSpan.FromSeconds(30)));

        var closeTask = Task.Run(async () =>
        {
            await Task.Delay(150);
            listener2.Dispose();
        });
        var closedEx = Assert.Throws<KmipLibraryException>(() => listener2.Accept());
        Assert.Equal(ErrorKind.ListenerClosed, closedEx.Kind);
        await closeTask;
    }

    /// <summary>
    /// Who connects and sends a byte of a TLS record now and then is closed in time: no read of it times out.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ASlowHandshakeIsBounded(bool ownTimeout)
    {
        var server = TestServer.Get();
        var bound = TimeSpan.FromSeconds(1);
        var options = new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("client.pem"))
            .WithKeyFile(server.FilePath("client.key"))
            .WithCaFile(server.FilePath("ca.pem"));
        // Without one of its own, the listener's timeout bounds the whole handshake.
        options = ownTimeout ? options.WithHandshakeTimeout(bound) : options.WithTimeout(bound);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.WithHandshakeTimeout(TimeSpan.Zero));
        using var listener = Listener.Bind(options);
        using var peer = new TcpClient();
        await peer.ConnectAsync("127.0.0.1", listener.Port);
        using var stop = new CancellationTokenSource();
        Task slow = Task.Run(async () =>
        {
            // A handshake record of 512 bytes, one byte at a time: more than a minute.
            NetworkStream stream = peer.GetStream();
            await stream.WriteAsync(new byte[] { 22, 3, 1, 2, 0, 1, 0, 1, 252 });
            for (int i = 0; i < 400; i++)
            {
                await Task.Delay(200, stop.Token);
                await stream.WriteAsync(new byte[] { 0 });
            }
        });
        var accepting = Task.Run(() => Record.Exception(() => listener.Accept()));
        Assert.IsType<KmipLibraryException>(await accepting.WaitAsync(TimeSpan.FromSeconds(20)));
        await stop.CancelAsync();
        // Cancelled, or the connection was closed under it.
        Assert.NotNull(await Record.ExceptionAsync(() => slow));
    }

    [Fact]
    public void HandlerAnswersServerRequestsAndRedactsUnexpectedExceptions()
    {
        var server = TestServer.Get();
        string? seenPutId = null;
        string? seenNotifyId = null;
        KmipVersion? seenMessageVersion = null;

        var handler = new Handler()
            .OnMessage(v => seenMessageVersion = v)
            .OnPut(put =>
            {
                seenPutId = put.UniqueIdentifier?.Text;
                if (put.UniqueIdentifier?.Text == "refuse-me")
                {
                    throw new KmipRefusal(ResultReason.PermissionDenied, "policy denied");
                }
                if (put.UniqueIdentifier?.Text == "boom")
                {
                    throw new InvalidOperationException("internal-db-password-leak");
                }
            })
            .OnNotify(notify => seenNotifyId = notify.UniqueIdentifier?.Text);

        // Use Client.Over(Kmip.Respond) to send Put, Notify, Query, KmipRefusal, and unexpected exception!
        using var loopback = Client.Over(new RespondTransport(handler), KmipVersion.V2_1);
        loopback.Notify(new NotifyRequest()
            .WithUniqueIdentifier("notified-42")
            .WithAttributes(new Attributes().AddEnumeration(Tag.State, State.Active)));
        Assert.Equal("notified-42", seenNotifyId);
        Assert.Equal(KmipVersion.V2_1, seenMessageVersion);

        Item symKey = Structures.SymmetricKey(Structures.KeyBlock(
            KeyFormatType.Raw, new byte[16], CryptographicAlgorithm.Aes, 128));

        var refused = Assert.Throws<KmipServerException>(() => loopback.Put(new PutRequest()
            .WithUniqueIdentifier("refuse-me")
            .WithPutFunction(PutFunction.New)
            .WithObject(symKey)));
        Assert.Equal(ResultReason.PermissionDenied, refused.ResultReason);
        Assert.Contains("policy denied", refused.ResultMessage ?? refused.Message);

        using var traced = new StringWriter();
        using var listener = new TextWriterTraceListener(TextWriter.Synchronized(traced));
        Trace.Listeners.Add(listener);
        KmipServerException boomEx;
        try
        {
            boomEx = Assert.Throws<KmipServerException>(() => loopback.Put(new PutRequest()
                .WithUniqueIdentifier("boom")
                .WithPutFunction(PutFunction.New)
                .WithObject(symKey)));
        }
        finally
        {
            Trace.Listeners.Remove(listener);
        }
        // What is thrown stays on this side, where it is traced.
        Assert.Contains("a handler failed; the request is refused", traced.ToString());
        Assert.Contains("internal-db-password-leak", traced.ToString());
        Assert.Equal("boom", seenPutId);
        Assert.Equal(ResultReason.GeneralFailure, boomEx.ResultReason);
        Assert.DoesNotContain("internal-db-password-leak", boomEx.Message);
        Assert.DoesNotContain("internal-db-password-leak", boomEx.ResultMessage ?? "");
        Assert.Contains("the client failed to handle the request", boomEx.ResultMessage ?? boomEx.Message);
    }

    private sealed class RespondTransport(Handler handler) : ITransport
    {
        public byte[] Exchange(byte[] request) => Kmip.Respond(handler, request).Bytes;
    }

    [Fact]
    public void ErrorOriginsAndNativeLoggingWork()
    {
        var server = TestServer.Get();

        // Server error
        using (var client = Client.Connect(server.Options()))
        {
            var srv = Assert.Throws<KmipServerException>(() => client.Get("nonexistent-id").Send());
            Assert.Equal(Origin.Server, srv.Origin);
            Assert.Equal(ErrorKind.Server, srv.Kind);
            Assert.False(srv.NothingWasSent);
            Assert.NotEqual(0u, srv.ResultStatus);
            Assert.StartsWith($"KmipServerException[Server]: {srv.Message} (hint: {srv.Hint})", srv.ToString());
            Assert.Contains(nameof(ErrorOriginsAndNativeLoggingWork), srv.ToString());
        }

        // Library error
        var lib = Assert.Throws<KmipLibraryException>(() => Client.Connect(new ClientOptions()));
        Assert.Equal(Origin.Library, lib.Origin);
        Assert.Equal(ErrorKind.InvalidArgument, lib.Kind);
        Assert.True(lib.NothingWasSent);

        // Native logging callback
        var lines = new ConcurrentQueue<(LogLevel Level, string Target, string Message)>();
        Kmip.EnableLogging(LogLevel.Debug, (level, target, msg) => lines.Enqueue((level, target, msg)));
        try
        {
            Assert.Equal(LogLevel.Debug, Kmip.LoggingLevel);
            using var client = Client.Connect(server.Options());
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.Equal(LogLevel.Off, Kmip.LoggingLevel);
        Assert.NotEmpty(lines);

        // A level the library refuses changes nothing: the sink before it stays.
        lines.Clear();
        Kmip.EnableLogging(LogLevel.Debug, (level, target, msg) => lines.Enqueue((level, target, msg)));
        try
        {
            Assert.ThrowsAny<KmipException>(() => Kmip.EnableLogging((LogLevel)99, (_, _, _) => { }));
            Client.Connect(server.Options()).Dispose();
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.NotEmpty(lines);
    }

    [Fact]
    public void IdentifierCheckDetectsMismatchAndCanBeDisabled()
    {
        var server = TestServer.Get();
        using var strict = Client.Connect(server.OtherIdentifierOptions());
        Id id = strict.CreateAesKey(128).WithName("csharp-idcheck").Send().UniqueIdentifier!;

        var mismatch = Assert.Throws<KmipLibraryException>(() => strict.Get(id).Send());
        Assert.Equal(ErrorKind.InvalidResponse, mismatch.Kind);

        var okPerCall = strict.Send(new GetRequest().WithUniqueIdentifier(id), new Call().WithIdentifierCheck(IdentifierCheck.Off));
        Assert.Equal(id.Text + "-other", okPerCall.UniqueIdentifier?.Text);

        strict.SetSettings(new Settings().WithIdentifierCheck(IdentifierCheck.Off));
        var okClient = strict.Get(id).Send();
        Assert.Equal(id.Text + "-other", okClient.UniqueIdentifier?.Text);
    }

    [Fact]
    public void UnreadAnswerCapturesBytesAndErasesCleanly()
    {
        var server = TestServer.Get();

        // Off by default
        using (var off = Client.Connect(server.UnreadableOptions(Encoding.Json)))
        {
            var ex = Assert.Throws<KmipLibraryException>(() => off.Ping(new PingRequest()));
            Assert.Equal(ErrorKind.InvalidResponse, ex.Kind);
            Assert.Null(ex.UnreadAnswer);
        }

        // Enabled via ClientOptions
        using (var on = Client.Connect(server.UnreadableOptions(Encoding.Json).WithKeepUnreadAnswer(4096)))
        {
            var ex = Assert.Throws<KmipLibraryException>(() => on.Ping(new PingRequest()));
            Assert.Equal(ErrorKind.InvalidResponse, ex.Kind);
            Assert.NotNull(ex.UnreadAnswer);
            var unread = ex.UnreadAnswer!;
            Assert.Equal(Encoding.Json, unread.Encoding);
            Assert.NotEmpty(unread.Bytes());
            Assert.True(unread.TotalLength >= (ulong)unread.Bytes().Length);
            Assert.False(string.IsNullOrEmpty(unread.Text()));
            Assert.DoesNotContain(unread.Text(), ex.Message);

            unread.Erase();
            Assert.All(unread.Bytes(), b => Assert.Equal((byte)0, b));
            Assert.All(unread.Text(), c => Assert.Equal('\0', c));
        }
    }
}
