package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * What a function the library calls (a trace, a transport, a handler) may not
 * do to the object it runs under, and what closing waits for: the C objects
 * must never be freed while a call of the library uses them.
 */
class ReentryTest {
    private static final QueryRequest QUERY =
        new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));

    /** A client whose transport answers with {@code handler}, on this thread. */
    private static Client loopBack(Handler handler) {
        return Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V3_0);
    }

    /** Runs {@code body}, keeping what it throws. */
    private static void attempt(List<Throwable> thrown, Runnable body) {
        try {
            body.run();
        } catch (Throwable failure) {
            thrown.add(failure);
        }
    }

    private static void allRefused(List<Throwable> thrown) {
        assertFalse(thrown.isEmpty(), "the function was not called");
        for (Throwable failure : thrown) {
            assertInstanceOf(IllegalStateException.class, failure, failure.toString());
        }
    }

    @Test
    void aTraceCannotCloseOrUseItsClient() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        try (Client client = loopBack(new Handler())) {
            client.setTrace(event -> {
                attempt(thrown, client::close);
                attempt(thrown, () -> client.query(QUERY));
                attempt(thrown, () -> client.setTrace(null));
            });
            client.query(QUERY);
            assertFalse(client.isClosed());
            allRefused(thrown);
            // Still a client like any other.
            client.setTrace(null);
            client.query(QUERY);
        }
    }

    @Test
    void aTransportCannotCloseOrUseItsClient() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Client> self = new AtomicReference<>();
        Handler handler = new Handler();
        Transport transport = request -> {
            attempt(thrown, () -> self.get().close());
            attempt(thrown, () -> self.get().version());
            return Kmip.respond(handler, request).reply();
        };
        try (Client client = Client.over(transport, KmipVersion.V3_0)) {
            self.set(client);
            client.query(QUERY);
            assertFalse(client.isClosed());
            allRefused(thrown);
        }
    }

    @Test
    void aHandlerCannotUseTheClientItAnswersFor() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Client> self = new AtomicReference<>();
        Handler handler = new Handler().onQuery((query, version, answer) -> {
            attempt(thrown, () -> self.get().query(QUERY));
            attempt(thrown, () -> self.get().close());
            return answer;
        });
        try (Client client = loopBack(handler)) {
            self.set(client);
            client.query(QUERY);
            allRefused(thrown);
        }
    }

    @Test
    void aTraceCannotCloseTheBatchBeingSent() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        try (Client client = loopBack(new Handler()); Batch batch = client.batch()) {
            Receipt<QueryResponse> receipt = batch.add(QUERY);
            client.setTrace(event -> {
                attempt(thrown, batch::close);
                attempt(thrown, () -> batch.add(QUERY));
            });
            BatchResults results = batch.send();
            assertTrue(results.get(receipt).operations().size() > 0);
            allRefused(thrown);
            client.setTrace(null);
            // The batch is whole: it can be filled and sent again.
            batch.add(QUERY);
            assertEquals(1, batch.send().size());
        }
    }

    @Test
    void aTraceCannotCloseThePoolOfItsClient() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Pool> self = new AtomicReference<>();
        ClientOptions options = TestServer.get().options().trace(event -> attempt(thrown, () -> self.get().close()));
        try (Pool pool = Pool.open(options, 1)) {
            self.set(pool);
            try (Client client = pool.get()) {
                assertThrows(KmipException.class, () -> client.get(new GetRequest().uniqueIdentifier("no-such")));
            }
            allRefused(thrown);
            try (Client again = pool.get()) {
                assertEquals(KmipVersion.V2_1, again.version());
            }
        }
    }

    @Test
    void aHandlerCannotCloseTheConnectionItServes() throws Exception {
        TestServer test = TestServer.get();
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Connection> self = new AtomicReference<>();
        Handler handler = new Handler().onQuery((query, version, answer) -> {
            attempt(thrown, () -> self.get().close());
            attempt(thrown, () -> self.get().peer());
            return answer;
        });
        try (Listener listener = Listener.bind(listenerOptions(test))) {
            CompletableFuture<ServeEnd> served = CompletableFuture.supplyAsync(() -> {
                try (Connection connection = listener.accept()) {
                    self.set(connection);
                    return connection.serve(handler);
                }
            });
            try (Client server = Client.connect(test.options().port(listener.port()).versions(KmipVersion.V2_1))) {
                server.query(QUERY);
            }
            assertEquals(ServeEnd.CLOSED, served.get(30, TimeUnit.SECONDS));
        }
        allRefused(thrown);
    }

    static ListenerOptions listenerOptions(TestServer test) {
        return new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem"))
            .keyFile(test.file("server.key"))
            .caFile(test.file("ca.pem"))
            .timeout(Duration.ofSeconds(10));
    }

    /** Closing a listener waits for the accept in progress, which still has it. */
    @Test
    void closingAListenerWaitsForAccept() throws Exception {
        TestServer test = TestServer.get();
        Listener listener = Listener.bind(listenerOptions(test));
        int port = listener.port();
        AtomicReference<Object> accepted = new AtomicReference<>();
        // Each end stays open until the other is done: a connection closed
        // while the other end is still in the handshake cuts it short.
        CountDownLatch connected = new CountDownLatch(1);
        CountDownLatch answered = new CountDownLatch(1);
        Thread accepting = new Thread(() -> {
            try (Connection connection = listener.accept()) {
                accepted.set(connection.toString());
                answered.countDown();
                connected.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException failure) {
                Thread.currentThread().interrupt();
            } catch (RuntimeException failure) {
                accepted.set(failure);
            } finally {
                answered.countDown();
            }
        }, "accepting");
        accepting.setDaemon(true);
        accepting.start();
        Thread.sleep(300);
        Thread closer = new Thread(listener::close, "closer");
        closer.setDaemon(true);
        closer.start();
        closer.join(500);
        assertTrue(closer.isAlive(), "close() returned while accept() was using the listener");
        // A server connects: the accept returns, then the close.
        try (Client server = Client.connect(test.options().port(port).versions(KmipVersion.V2_1))) {
            assertEquals(KmipVersion.V2_1, server.version());
            assertTrue(answered.await(10, TimeUnit.SECONDS), "accept() did not return");
        } finally {
            connected.countDown();
        }
        accepting.join(10_000);
        closer.join(10_000);
        assertFalse(closer.isAlive(), "close() did not return after accept()");
        assertTrue(listener.toString().contains("closed"));
        assertTrue(accepted.get() instanceof String, String.valueOf(accepted.get()));
    }

    /**
     * A future chained on the library's thread sends again while the pool
     * closes: the send fails at once instead of waiting for the close, which
     * waits for that same thread.
     */
    @Test
    void closingAnAsyncPoolDoesNotWaitForItself() throws Exception {
        AsyncPool pool = AsyncPool.open(TestServer.get().options(), 2, Runnable::run);
        GetRequest missing = new GetRequest().uniqueIdentifier("no-such");
        CompletableFuture<GetResponse> chained = pool.get(missing).handle((response, failure) -> pool.get(missing))
            .thenCompose(next -> next);
        Thread closer = new Thread(pool::close, "closer");
        closer.setDaemon(true);
        closer.start();
        closer.join(10_000);
        assertFalse(closer.isAlive(), "close() waits for a send of its own thread");
        Throwable failure = assertThrows(CompletionException.class, chained::join).getCause();
        assertTrue(failure instanceof IllegalStateException || failure instanceof KmipException, failure.toString());
        // After close, sending fails in the future it returns.
        Throwable after = assertThrows(CompletionException.class, () -> pool.get(missing).join()).getCause();
        assertInstanceOf(IllegalStateException.class, after);
        assertEquals("AsyncPool[closed]", pool.toString());
    }
}
