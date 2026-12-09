package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * How the library is loaded, and what a library that cannot be used makes
 * the binding throw: in a Java of its own, since a JVM loads it once.
 */
class LoadingTest {
    /** Uses the binding three times and prints what each use threw. */
    public static final class Probe {
        private Probe() {}

        public static void main(String[] arguments) {
            List<Runnable> uses = List.of(
                () -> Kmip.libraryVersion(),
                () -> Kmip.tagName(0x420094),
                () -> new ClientOptions().host("localhost").timeout(java.time.Duration.ofSeconds(1)));
            for (Runnable use : uses) {
                try {
                    use.run();
                    System.out.println("no error");
                } catch (Throwable thrown) {
                    System.out.println(thrown.getClass().getName() + ": " + thrown.getMessage());
                }
            }
            try {
                Client.connect(new ClientOptions().host("localhost"));
                System.out.println("no error");
            } catch (Throwable thrown) {
                System.out.println(thrown.getClass().getName() + ": " + thrown.getMessage());
            }
        }
    }

    private static List<String> probe(String library) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.add("--enable-native-access=ALL-UNNAMED");
        command.add("-D" + Library.PROPERTY + "=" + library);
        command.add("-classpath");
        command.add(System.getProperty("java.class.path"));
        command.add(Probe.class.getName());
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(false);
        builder.environment().remove(Library.VARIABLE);
        Process process = builder.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        process.getErrorStream().readAllBytes();
        assertEquals(0, process.waitFor(), output);
        return output.lines().toList();
    }

    @Test
    void aFileThatIsNotALibraryFailsEveryUseTheSameClearWay(@TempDir Path directory)
            throws IOException, InterruptedException {
        Path file = Files.writeString(directory.resolve("libkmipkit_c.so"), "not a library\n");
        List<String> lines = probe(file.toString());
        String expected = "java.lang.UnsatisfiedLinkError: the system property kmipkit.library.path names "
            + file + ", which cannot be loaded as a library";
        assertEquals(4, lines.size(), String.join("\n", lines));
        // The options are Java: they are built without the library.
        assertEquals("no error", lines.get(2), String.join("\n", lines));
        for (int n : new int[] {0, 1, 3}) {
            assertTrue(lines.get(n).startsWith(expected), lines.get(n));
            assertTrue(lines.get(n).endsWith(
                " (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)"), lines.get(n));
            assertEquals(lines.get(0), lines.get(n), "every use says the same");
        }
        // The system's loader says why, after the name of the file.
        assertTrue(lines.get(0).length() > (expected
            + " (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)").length(), lines.get(0));
    }

    @Test
    void aFileThatIsNotThereFailsEveryUseTheSameWay(@TempDir Path directory)
            throws IOException, InterruptedException {
        Path file = directory.resolve("nothing.so");
        List<String> lines = probe(file.toString());
        String expected = "java.lang.UnsatisfiedLinkError: the system property kmipkit.library.path names "
            + file + ", which is not a file";
        assertEquals(List.of(expected, expected, "no error", expected), lines);
    }

    @Test
    void theLibraryIsOfTheVersionOfTheJar() {
        assertEquals(Library.VERSION, Kmip.libraryVersion());
        String pom = System.getProperty("kmipkit.version");
        if (pom != null) {
            assertEquals(pom, Library.VERSION, "Library.VERSION is the version of pom.xml");
        }
        assertNull(Library.versionProblem("0.1.0", "0.1.0"));
        assertEquals("the KMIPKit library is version 0.2.0, and this jar is version 0.1.0: use the "
                + "library built from the same commit as the jar, or -Dkmipkit.library.checkVersion=false "
                + "to use it anyway (docs/java/troubleshooting.md#the-library-is-of-another-version)",
            Library.versionProblem("0.2.0", "0.1.0"));
    }
}
