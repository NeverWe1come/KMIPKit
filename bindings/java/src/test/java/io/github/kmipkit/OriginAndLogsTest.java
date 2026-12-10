package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.RevocationReasonCode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Where an error comes from (the two subclasses, the prefixes of the
 * messages, the detail), and the library's logs: off by default, turned on
 * from code, from the environment and from a system property, and never with
 * a secret in them.
 */
class OriginAndLogsTest {
    private static final String PASSWORD = "a-password-that-must-not-leak";
    private static final byte[] PLAINTEXT = "PLAINTEXT-THAT-MUST-NOT-LEAK".getBytes(StandardCharsets.UTF_8);

    /** What {@code io.github.kmipkit} and the loggers under it received. */
    private static final class Records extends Handler implements AutoCloseable {
        final List<LogRecord> all = new CopyOnWriteArrayList<>();
        private final Logger logger = Logger.getLogger(Logs.LOGGER);

        Records() {
            setLevel(Level.ALL);
            logger.setLevel(Level.ALL);
            logger.setUseParentHandlers(false);
            logger.addHandler(this);
        }

        @Override
        public void publish(LogRecord record) {
            all.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {
            Kmip.disableLogging();
            logger.removeHandler(this);
            logger.setUseParentHandlers(true);
            logger.setLevel(null);
        }

        List<String> at(Level level) {
            return all.stream().filter(r -> r.getLevel() == level).map(LogRecord::getMessage).toList();
        }
    }

    /** A key's whole life, and a Get the server refuses; gives the key's bytes. */
    private static byte[] lifecycle(Client client) {
        Id key = client.createAesKey(256)
            .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier();
        client.activate(key).send();
        client.encrypt(key, PLAINTEXT).send();
        byte[] material = client.keyBytes(client.get(key).send().object());
        assertThrows(KmipServerException.class, () -> client.get("no-such-object").send());
        client.retire(key, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)).send();
        return material;
    }

    @Test
    void everyKindHasTheOriginTheLibrarySays() {
        for (ErrorKind kind : ErrorKind.values()) {
            assertEquals(Native.kmip_status_origin(kind.number()), Origin.of(kind).number(), kind.name());
            assertEquals(Origin.of(kind), new KmipException(kind, "made by a program").origin());
        }
        assertEquals(Origin.SERVER, Origin.of(ErrorKind.SERVER));
        assertEquals(Origin.SERVER, Origin.of(ErrorKind.PENDING));
        assertEquals(Origin.SERVER, Origin.of(ErrorKind.NOT_PERFORMED));
        assertEquals(Origin.LIBRARY, Origin.of(ErrorKind.TIMEOUT));
        assertThrows(IllegalArgumentException.class, () -> new KmipLibraryException(ErrorKind.SERVER, "x"));
        assertThrows(IllegalArgumentException.class, () -> new KmipServerException(ErrorKind.TLS, "x"));
        assertEquals("as given", new KmipServerException(ErrorKind.SERVER, "as given").getMessage());
    }

    @Test
    void twoCatchesTellTheOriginsApart() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options())) {
            try {
                client.get("no-such-object").send();
                throw new AssertionError("the server has no such object");
            } catch (KmipServerException refused) {
                assertTrue(refused.isServer());
                assertFalse(refused.isLibrary());
                assertEquals(ResultReason.ITEM_NOT_FOUND, refused.resultReason());
                assertEquals(
                    "KMIP server: Get refused — Item Not Found: \"no object no-such-object\"",
                    refused.getMessage());
            } catch (KmipLibraryException failed) {
                throw new AssertionError("not the library's", failed);
            }
        }
        try {
            Client.connect(server.options().port(1)).close();
            throw new AssertionError("nothing listens on port 1");
        } catch (KmipServerException refused) {
            throw new AssertionError("not the server's", refused);
        } catch (KmipLibraryException failed) {
            assertEquals(ErrorKind.CONNECTION, failed.kind());
            assertEquals(Origin.LIBRARY, failed.origin());
            assertTrue(failed.getMessage().startsWith("KMIPKit: could not connect to localhost:1"), failed.getMessage());
            assertNotNull(failed.detail());
            assertFalse(failed.getMessage().contains("os error"), failed.getMessage());
        }
    }

    @Test
    void whatTheBindingRefusesIsTheLibrarys() {
        KmipLibraryException host = assertInstanceOf(KmipLibraryException.class,
            assertThrows(KmipException.class, () -> Client.connect(new ClientOptions())));
        assertEquals("KMIPKit: the options do not name the host", host.getMessage());
        assertEquals(ErrorKind.INVALID_ARGUMENT, host.kind());
        assertNull(host.detail());
    }

    @Test
    void theLogsAreOffUntilTurnedOnAndCarryNoSecret() throws InterruptedException {
        TestServer server = TestServer.get();
        ClientOptions options = server.options().credential("logs", PASSWORD);
        try (Records records = new Records()) {
            assertEquals(System.Logger.Level.OFF, Kmip.loggingLevel());
            try (Client client = Client.connect(options)) {
                lifecycle(client);
            }
            assertEquals(List.of(), records.all, "nothing is logged until asked for");

            // Everything, from several threads.
            Kmip.enableLogging(System.Logger.Level.TRACE);
            assertEquals(System.Logger.Level.TRACE, Kmip.loggingLevel());
            List<byte[]> keys = new CopyOnWriteArrayList<>();
            List<Throwable> failures = new CopyOnWriteArrayList<>();
            try (Pool pool = Pool.open(options, 2)) {
                List<Thread> threads = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    threads.add(Thread.ofPlatform().start(() -> {
                        try (Client client = pool.get()) {
                            keys.add(lifecycle(client));
                        } catch (Throwable failure) {
                            failures.add(failure);
                        }
                    }));
                }
                for (Thread thread : threads) {
                    thread.join();
                }
            }
            assertEquals(List.of(), failures);
            assertEquals(4, keys.size());
            for (LogRecord record : records.all) {
                assertTrue(record.getLoggerName().startsWith(Logs.LOGGER + "."), record.getLoggerName());
                assertTrue(record.getMessage().startsWith("conn="), record.getMessage());
            }
            for (Level level : new Level[] {Level.SEVERE, Level.INFO, Level.FINE, Level.FINER}) {
                assertFalse(records.at(level).isEmpty(), "no line at " + level);
            }
            List<String> refusals = records.at(Level.SEVERE).stream()
                .filter(line -> line.contains("KMIP server: Get refused")).toList();
            assertEquals(4, refusals.size());
            // The hint names what Java knows, not C.
            assertFalse(refusals.get(0).contains("kmip_"), refusals.get(0));

            String text = String.join("\n", records.all.stream().map(LogRecord::getMessage).toList());
            List<byte[]> secrets = new ArrayList<>(keys);
            secrets.add(PASSWORD.getBytes(StandardCharsets.UTF_8));
            secrets.add(PLAINTEXT);
            String lower = text.toLowerCase(Locale.ROOT);
            for (byte[] secret : secrets) {
                assertFalse(text.contains(new String(secret, StandardCharsets.ISO_8859_1)), "a secret as text");
                assertFalse(lower.contains(HexFormat.of().formatHex(secret)), "a secret in hexadecimal");
                assertFalse(text.contains(Base64.getEncoder().withoutPadding().encodeToString(secret)),
                    "a secret in base64");
            }

            // A level leaves out what is more detailed.
            records.all.clear();
            Kmip.enableLogging(System.Logger.Level.INFO);
            try (Client client = Client.connect(options)) {
                lifecycle(client);
            }
            assertFalse(records.at(Level.INFO).isEmpty());
            assertEquals(List.of(), records.at(Level.FINE));
            assertEquals(List.of(), records.at(Level.FINER));

            // And off again.
            Kmip.disableLogging();
            assertEquals(System.Logger.Level.OFF, Kmip.loggingLevel());
            records.all.clear();
            try (Client client = Client.connect(options)) {
                lifecycle(client);
            }
            assertEquals(List.of(), records.all);
        }
        assertEquals(0, server.stored());
    }

    @Test
    void aLoggerThatThrowsHarmsNothing() {
        try (Records records = new Records()) {
            Handler broken = new Handler() {
                @Override
                public void publish(LogRecord record) {
                    throw new IllegalStateException("the logger broke");
                }

                @Override
                public void flush() {}

                @Override
                public void close() {}
            };
            Logger logger = Logger.getLogger(Logs.LOGGER);
            logger.addHandler(broken);
            try {
                Kmip.enableLogging(System.Logger.Level.TRACE);
                try (Client client = Client.connect(TestServer.get().options())) {
                    lifecycle(client);
                }
            } finally {
                logger.removeHandler(broken);
            }
            assertFalse(records.all.isEmpty());
        }
    }

    /** A Java of its own, for what is read once: prints the level, then fails to connect. */
    public static final class Probe {
        private Probe() {}

        public static void main(String[] arguments) {
            System.out.println("level " + Kmip.loggingLevel());
            try {
                Client.connect(new ClientOptions().host("localhost").port(1)).close();
            } catch (KmipLibraryException expected) {
                System.out.println(expected.kind());
            }
        }
    }

    private record Printed(String out, String err) {}

    private static Printed probe(String property, Map<String, String> environment, Path directory)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "--enable-native-access=ALL-UNNAMED"));
        String library = System.getProperty(Library.PROPERTY);
        if (library != null) {
            command.add("-D" + Library.PROPERTY + "=" + library);
        }
        if (property != null) {
            command.add("-D" + Logs.PROPERTY + "=" + property);
        }
        command.addAll(List.of("-classpath", System.getProperty("java.class.path"), Probe.class.getName()));
        Path out = directory.resolve("out.txt");
        Path err = directory.resolve("err.txt");
        ProcessBuilder builder = new ProcessBuilder(command)
            .redirectOutput(out.toFile()).redirectError(err.toFile());
        builder.environment().remove("KMIPKIT_LOG");
        builder.environment().remove("KMIPKIT_LOG_FILE");
        builder.environment().putAll(environment);
        assertEquals(0, builder.start().waitFor(), () -> read(err));
        return new Printed(read(out), read(err));
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (IOException failure) {
            throw new IllegalStateException(failure);
        }
    }

    @Test
    void theEnvironmentAndTheSystemPropertyTurnThemOn(@TempDir Path directory) throws Exception {
        Printed off = probe(null, Map.of(), directory);
        assertEquals(List.of("level OFF", "CONNECTION"), off.out().lines().toList());
        assertFalse(off.err().contains("kmipkit::"), off.err());

        Printed environment = probe(null, Map.of("KMIPKIT_LOG", "debug"), directory);
        assertTrue(environment.out().startsWith("level DEBUG"), environment.out());
        assertTrue(environment.err().contains("ERROR kmipkit::client: conn="), environment.err());
        assertTrue(environment.err().contains("KMIPKit: could not connect to localhost:1"), environment.err());

        Path file = directory.resolve("kmipkit.log");
        Printed toFile = probe(null,
            Map.of("KMIPKIT_LOG", "error", "KMIPKIT_LOG_FILE", file.toString()), directory);
        assertTrue(toFile.out().startsWith("level ERROR"), toFile.out());
        assertFalse(toFile.err().contains("kmipkit::"), toFile.err());
        assertTrue(read(file).contains("KMIPKit: could not connect to localhost:1"), read(file));

        // The property wins over the environment.
        Printed property = probe("info", Map.of("KMIPKIT_LOG", "trace"), directory);
        assertTrue(property.out().startsWith("level INFO"), property.out());
        assertTrue(property.err().contains("ERROR kmipkit::client: conn="), property.err());

        // What is not a level is one line, and changes nothing.
        for (Printed wrong : List.of(
                probe("loud", Map.of(), directory), probe(null, Map.of("KMIPKIT_LOG", "loud"), directory))) {
            assertTrue(wrong.out().startsWith("level OFF"), wrong.out());
            assertEquals(1, wrong.err().lines().filter(line -> line.contains("is not a level")).count(), wrong.err());
        }
    }
}
