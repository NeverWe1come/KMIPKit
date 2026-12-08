package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;

/**
 * The examples (bindings/java/examples) are Java this binding accepts: every
 * one is compiled, with every warning an error, so that none can show a
 * method that does not exist or a field that was renamed.
 */
class ExamplesTest {
    @Test
    void theExamplesCompile() throws IOException {
        Path examples = TestServer.repository().resolve("bindings/java/examples");
        List<Path> sources;
        try (Stream<Path> files = Files.list(examples)) {
            sources = files.filter(path -> path.toString().endsWith(".java")).sorted().toList();
        }
        // Common.java and the nine examples.
        assertEquals(10, sources.size(), sources::toString);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests run on a JDK");
        Path output = Files.createTempDirectory("kmipkit-examples");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StringWriter messages = new StringWriter();
        try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
            List<String> options = List.of(
                "-Xlint:all", "-Werror",
                "-classpath", System.getProperty("java.class.path"),
                "-d", output.toString());
            boolean compiled = compiler.getTask(messages, files, diagnostics, options, null,
                files.getJavaFileObjectsFromPaths(sources)).call();
            StringBuilder report = new StringBuilder(messages.toString());
            diagnostics.getDiagnostics().forEach(diagnostic -> report.append(diagnostic).append('\n'));
            assertTrue(compiled, () -> "the examples do not compile:\n" + report);
        }
    }
}
