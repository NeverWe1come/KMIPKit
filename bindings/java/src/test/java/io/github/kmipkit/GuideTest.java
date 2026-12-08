package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;

/**
 * The Java of the guide (docs/java.md) is Java this binding accepts: every
 * block is compiled, so that the guide cannot show a method that does not
 * exist or a field that was renamed.
 *
 * <p>A block that declares a class is compiled as it is. One that declares
 * methods ({@code static ...}) goes into a class of its own; any other is the
 * body of a method that has what the guide takes as given: a client and the
 * identifier of a key.
 */
class GuideTest {
    private static final String IMPORTS = """
        import io.github.kmipkit.*;
        import io.github.kmipkit.spec.*;
        import io.github.kmipkit.vendors.*;
        import java.nio.charset.StandardCharsets;
        import java.nio.file.Path;
        import java.time.Duration;
        import java.util.ArrayList;
        import java.util.List;
        import java.util.concurrent.CompletableFuture;
        import java.util.concurrent.ExecutorService;
        import java.util.concurrent.Executors;
        import java.util.concurrent.Future;
        """;

    @Test
    void theJavaOfTheGuideCompiles() throws IOException {
        // git on Windows may check the guide out with CRLF line ends.
        String guide = Files.readString(TestServer.repository().resolve("docs/java.md")).replace("\r\n", "\n");
        Matcher blocks = Pattern.compile("```java\\n(.*?)```", Pattern.DOTALL).matcher(guide);
        Path directory = Files.createTempDirectory("kmipkit-guide");
        List<Path> sources = new ArrayList<>();
        StringBuilder guideClass = new StringBuilder(IMPORTS).append("\nclass Guide {\n");
        int count = 0;
        while (blocks.find()) {
            String block = blocks.group(1);
            count++;
            Matcher declared = Pattern.compile("(?m)^class (\\w+)").matcher(block);
            if (declared.find()) {
                Path source = directory.resolve(declared.group(1) + ".java");
                Files.writeString(source, block);
                sources.add(source);
            } else if (block.startsWith("static ")) {
                guideClass.append(block).append('\n');
            } else {
                guideClass.append("void block").append(count)
                    .append("(Client client, String id) throws Exception {\n")
                    .append(block).append("}\n");
            }
        }
        assertTrue(count >= 10, "the guide has its examples in ```java blocks");
        Path source = directory.resolve("Guide.java");
        Files.writeString(source, guideClass.append("}\n"));
        sources.add(source);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests run on a JDK");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StringWriter messages = new StringWriter();
        try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
            List<String> options = List.of(
                "-Xlint:all", "-Werror",
                "-classpath", System.getProperty("java.class.path"),
                "-d", directory.resolve("classes").toString());
            boolean compiled = compiler.getTask(messages, files, diagnostics, options, null,
                files.getJavaFileObjectsFromPaths(sources)).call();
            StringBuilder report = new StringBuilder(messages.toString());
            diagnostics.getDiagnostics().forEach(diagnostic -> report.append(diagnostic).append('\n'));
            assertTrue(compiled, () -> "the Java of docs/java.md does not compile (" + directory + "):\n" + report);
        }
    }
}
