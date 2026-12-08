package io.github.kmipkit;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

/**
 * The fake servers of the Rust tests (bindings/java/test-server), started
 * once for all the tests: KMIP 2.1 over TLS and KMIP 3.0 over HTTPS on the
 * loopback interface. Built with cargo; the tests that need it are skipped
 * when cargo is not there.
 */
final class TestServer {
    private static TestServer started;
    private static String unavailable;

    final int port;
    final int httpsPort;
    final Path directory;
    private final Process process;
    private final BufferedReader out;
    private final Writer in;

    private TestServer(Process process, Path directory) throws IOException {
        this.process = process;
        this.directory = directory;
        this.out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        this.in = new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8);
        String ready = out.readLine();
        if (ready == null || !ready.startsWith("ready ")) {
            throw new IOException("the test server did not start: " + ready);
        }
        String[] ports = ready.split(" ");
        this.port = Integer.parseInt(ports[1]);
        this.httpsPort = Integer.parseInt(ports[2]);
    }

    static Path repository() {
        return Path.of(System.getProperty("kmipkit.repository", "../..")).toAbsolutePath().normalize();
    }

    /** The server, started on first use; the test is skipped without cargo. */
    static synchronized TestServer get() {
        if (started == null && unavailable == null) {
            try {
                started = start();
            } catch (IOException | InterruptedException failure) {
                unavailable = failure.getMessage();
            }
        }
        assumeTrue(started != null, () -> "no test server: " + unavailable);
        return started;
    }

    private static TestServer start() throws IOException, InterruptedException {
        Path repository = repository();
        Path target = repository.resolve("bindings/java/target/test-server");
        ProcessBuilder build = new ProcessBuilder("cargo", "build", "--quiet",
            "--manifest-path", repository.resolve("bindings/java/test-server/Cargo.toml").toString(),
            "--target-dir", target.toString())
            .redirectErrorStream(true);
        Process cargo;
        try {
            cargo = build.start();
        } catch (IOException missing) {
            throw new IOException("cargo cannot be run: " + missing.getMessage(), missing);
        }
        String output = new String(cargo.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (cargo.waitFor() != 0) {
            throw new IllegalStateException("the test server does not build:\n" + output);
        }
        String name = "kmipkit-java-testserver"
            + (System.getProperty("os.name").startsWith("Windows") ? ".exe" : "");
        Path directory = Files.createTempDirectory("kmipkit-java-test");
        Process process = new ProcessBuilder(target.resolve("debug").resolve(name).toString(), directory.toString())
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start();
        TestServer server = new TestServer(process, directory);
        Runtime.getRuntime().addShutdownHook(new Thread(process::destroy));
        return server;
    }

    /** How many objects the TLS server holds. */
    synchronized int stored() {
        try {
            in.write("stored?\n");
            in.flush();
            String line = out.readLine();
            return Integer.parseInt(line.substring("stored ".length()));
        } catch (IOException failure) {
            throw new IllegalStateException(failure);
        }
    }

    Path file(String name) {
        return directory.resolve(name);
    }

    /** Options for the TLS server, with the client's certificate. */
    ClientOptions options() {
        return new ClientOptions()
            .host("localhost")
            .port(port)
            .caFile(file("ca.pem"))
            .certificateFile(file("client.pem"))
            .keyFile(file("client.key"))
            .timeout(Duration.ofSeconds(10));
    }

    boolean alive() {
        return process.isAlive();
    }
}
