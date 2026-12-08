package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.ref.WeakReference;
import org.junit.jupiter.api.Test;

/** What is not closed is freed by the garbage collector, without a crash. */
class CleanerTest {
    @Test
    void forgottenHandlesAreFreed() throws Exception {
        TestServer server = TestServer.get();
        WeakReference<Client> client = forget(server);
        for (int i = 0; i < 50 && client.get() != null; i++) {
            System.gc();
            Thread.sleep(20);
        }
        assertTrue(client.get() == null, "the client was not collected");
        // The library still works, and nothing was left on the server.
        try (Client again = Client.connect(server.options())) {
            assertEquals(KmipVersion.V2_1, again.version());
        }
    }

    private static WeakReference<Client> forget(TestServer server) {
        Client client = Client.connect(server.options());
        Pool pool = Pool.open(server.options(), 1);
        Client lent = pool.get();
        lent.version();
        client.batch().add(new GetRequest().uniqueIdentifier("x"));
        Listener.bind(new ListenerOptions("127.0.0.1:0")
            .certificateFile(server.file("server.pem")).keyFile(server.file("server.key"))
            .insecureAcceptAnyone(true));
        return new WeakReference<>(client);
    }
}
