package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.PutFunction;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** The other direction: what a server sends to the client (tests/c/abi.c). */
class ServeTest {
    /** What the handler of the tests received. */
    static final class Received {
        final AtomicInteger puts = new AtomicInteger();
        final AtomicInteger notifications = new AtomicInteger();
        final AtomicInteger queries = new AtomicInteger();
        final AtomicReference<String> putId = new AtomicReference<>();
        final AtomicInteger putObjectTag = new AtomicInteger();

        Handler handler() {
            return new Handler()
                .onPut(put -> {
                    if ("refuse-me".equals(put.uniqueIdentifier().text())) {
                        throw new KmipRefusal(ResultReason.PERMISSION_DENIED, "not this one");
                    }
                    puts.incrementAndGet();
                    putId.set(put.uniqueIdentifier().text());
                    putObjectTag.set(put.object().tag());
                    assertEquals(PutFunction.NEW, put.putFunction());
                })
                .onNotify(notify -> {
                    if (!"changed-key".equals(notify.uniqueIdentifier().text())
                        || notify.attributes().size() != 1) {
                        throw new IllegalStateException("not the notification sent");
                    }
                    notifications.incrementAndGet();
                })
                .onQuery((query, version, answer) -> {
                    if (version != KmipVersion.V2_1 || query.queryFunctions().size() != 1) {
                        throw new IllegalStateException("not the query sent");
                    }
                    queries.incrementAndGet();
                    return answer.withVendorIdentification("java");
                });
        }
    }

    /** A secret key as a server would put it. */
    static Item symmetricKey() {
        byte[] bytes = new byte[16];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) (i + 1);
        }
        return Item.structure(Tag.SYMMETRIC_KEY,
            Item.structure(Tag.KEY_BLOCK,
                Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
                Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, bytes)),
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)));
    }

    /** What the "server" of these tests does over a client: Put, Notify, Query. */
    static void sendAsServer(Client server, Received received) {
        PutRequest put = new PutRequest().uniqueIdentifier("pushed-key").putFunction(PutFunction.NEW)
            .object(symmetricKey());
        server.put(put);
        assertEquals(1, received.puts.get());
        assertEquals("pushed-key", received.putId.get());
        assertEquals(Tag.SYMMETRIC_KEY, received.putObjectTag.get());

        KmipException refused = assertThrows(KmipException.class,
            () -> server.put(put.uniqueIdentifier("refuse-me")));
        assertEquals(ResultReason.PERMISSION_DENIED, refused.resultReason());
        assertEquals("not this one", refused.resultMessage());

        server.notify(new NotifyRequest().uniqueIdentifier("changed-key")
            .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE)));
        assertEquals(1, received.notifications.get());

        QueryResponse answer = server.query(new QueryRequest()
            .queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
        assertEquals("java", answer.vendorIdentification());
        assertEquals(1, received.queries.get());
    }

    @Test
    void transportAndHandler() {
        Received received = new Received();
        Handler handler = received.handler();
        AtomicInteger closed = new AtomicInteger();
        Transport loopBack = new Transport() {
            @Override
            public byte[] exchange(byte[] request) {
                return Kmip.respond(handler, request).reply();
            }

            @Override
            public void close() {
                closed.incrementAndGet();
            }
        };
        try (Client server = Client.over(loopBack, KmipVersion.V2_1)) {
            sendAsServer(server, received);
        }
        assertEquals(1, closed.get());

        // A transport that fails says why.
        try (Client broken = Client.over(request -> {
            throw new java.io.IOException("the tunnel is down");
        }, KmipVersion.V2_1)) {
            KmipException failure = assertThrows(KmipException.class,
                () -> broken.get(new GetRequest().uniqueIdentifier("x")));
            assertTrue(failure.getMessage().contains("the tunnel is down"), failure.getMessage());
        }
    }

    @Test
    void anythingAHandlerThrowsIsAGeneralFailure() {
        Handler handler = new Handler().onPut(put -> {
            throw new IllegalStateException("a bug");
        });
        try (Client server = Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V2_1)) {
            KmipException refused = assertThrows(KmipException.class, () -> server.put(new PutRequest()
                .uniqueIdentifier("k").putFunction(PutFunction.NEW).object(symmetricKey())));
            assertEquals(ResultReason.GENERAL_FAILURE, refused.resultReason());
            // Without a function, a Notify is refused as not supported.
            KmipException unsupported = assertThrows(KmipException.class, () -> server.notify(
                new NotifyRequest().uniqueIdentifier("k")
                    .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE))));
            assertEquals(ResultReason.OPERATION_NOT_SUPPORTED, unsupported.resultReason());
        }
    }

    @Test
    void listener() throws Exception {
        TestServer test = TestServer.get();
        Received received = new Received();
        ListenerOptions options = new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem"))
            .keyFile(test.file("server.key"))
            .caFile(test.file("ca.pem"))
            .timeout(java.time.Duration.ofSeconds(10));
        try (Listener listener = Listener.bind(options)) {
            int port = listener.port();
            assertTrue(port != 0);
            CompletableFuture<ServeEnd> served = CompletableFuture.supplyAsync(() -> {
                try (Connection connection = listener.accept()) {
                    assertTrue(connection.peer().startsWith("127.0.0.1:"), connection.peer());
                    assertNotNull(connection.peerCertificate());
                    assertTrue(connection.peerCertificate().length > 100);
                    return connection.serve(received.handler());
                }
            });
            // The server's side: it connects to the client's listener.
            try (Client server = Client.connect(test.options().port(port).versions(KmipVersion.V2_1))) {
                sendAsServer(server, received);
            }
            assertEquals(ServeEnd.CLOSED, served.get(30, TimeUnit.SECONDS));
        }
    }

    /** An encrypted key needs its passphrase; an accept can give up and be tried again. */
    @Test
    void encryptedKeyAndAcceptTimeout() {
        TestServer test = TestServer.get();
        ListenerOptions options = new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("client.pem"))
            .keyFile(test.file("client-encrypted.key"))
            .caFile(test.file("ca.pem"));
        KmipException locked = assertThrows(KmipException.class, () -> Listener.bind(options));
        assertEquals(ErrorKind.CONFIGURATION, locked.kind());
        assertTrue(locked.hint().contains("ListenerOptions.keyPassphrase"), locked.hint());
        assertThrows(IllegalArgumentException.class, () -> options.acceptTimeout(java.time.Duration.ZERO));
        options.keyPassphrase("kmipkit test passphrase").acceptTimeout(java.time.Duration.ofMillis(100));
        assertTrue(!options.toString().contains("kmipkit test passphrase"), options.toString());
        try (Listener listener = Listener.bind(options)) {
            for (int attempt = 0; attempt < 2; attempt++) {
                long started = System.nanoTime();
                KmipException timedOut = assertThrows(KmipException.class, listener::accept);
                assertEquals(ErrorKind.TIMEOUT, timedOut.kind());
                assertTrue(System.nanoTime() - started >= 90_000_000L);
            }
        }
    }
}
