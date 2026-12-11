package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Answers as deep as the default {@code maxDepth} allows do not end the
 * process. On Windows a JVM before JDK 28 can leave a thread with 32 KB of
 * stack for native code (JDK-8394484), and such an answer takes more; the
 * library makes the stack ready itself (crates/kmipkit-ffi/src/stack.rs).
 *
 * <p>In a JVM of its own, with no options that concern its stack: without
 * that, the process ends there with no Java exception and no report.
 */
class DeepAnswersTest {
    /** The default {@code maxDepth}: what the server answers with. */
    private static final int LEVELS = 64;

    /** Reads the answers, each in a new thread. */
    public static final class Reader {
        private static volatile Object last;
        private static volatile Throwable failure;

        private Reader() {}

        public static void main(String[] arguments) throws InterruptedException {
            int port = Integer.parseInt(arguments[0]);
            Path directory = Path.of(arguments[1]);
            // Java code touches its stack 32 KB below its frame once it is
            // compiled: so the code a thread starts with has to be, and a
            // new thread has only the first pages of its stack.
            for (int i = 0; i < 4000; i++) {
                int number = i;
                inANewThread(() -> last = number);
            }
            for (Encoding encoding : List.of(Encoding.JSON, Encoding.XML, Encoding.TTLV)) {
                ClientOptions options = new ClientOptions()
                    .host("localhost").port(port).https(true).encoding(encoding)
                    .caFile(directory.resolve("ca.pem"))
                    .certificateFile(directory.resolve("client.pem"))
                    .keyFile(directory.resolve("client.key"));
                for (int connection = 0; connection < 10; connection++) {
                    Client[] client = new Client[1];
                    inANewThread(() -> client[0] = Client.connect(options));
                    String[] id = new String[1];
                    inANewThread(() -> id[0] = client[0].createAesKey(256).send().uniqueIdentifier().text());
                    for (int i = 0; i < 20; i++) {
                        inANewThread(() -> {
                            GetResponse answer = client[0].get(new GetRequest().uniqueIdentifier(id[0]));
                            Item deep = answer.extensions().get(0);
                            byte[] written = deep.encode(encoding);
                            last = Item.decode(encoding, written).toString();
                        });
                    }
                    inANewThread(() -> client[0].close());
                }
                System.out.println(encoding + " read");
            }
        }

        private static void inANewThread(Runnable work) throws InterruptedException {
            Thread thread = new Thread(work);
            thread.setUncaughtExceptionHandler((which, thrown) -> failure = thrown);
            thread.start();
            thread.join();
            if (failure != null) {
                throw new IllegalStateException(failure);
            }
        }
    }

    @Test
    void answersOfTheDefaultDepthAreReadInAnyThread() throws Exception {
        TestServer server = TestServer.get();
        String port = server.ask("deep " + LEVELS).substring("deep ".length());
        List<String> command = List.of(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "--enable-native-access=ALL-UNNAMED",
            "-D" + Library.PROPERTY + "=" + System.getProperty(Library.PROPERTY),
            "-classpath", System.getProperty("java.class.path"),
            Reader.class.getName(), port, server.file("").toString());
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
        assertTrue(output.contains("TTLV read"), output);
    }
}
