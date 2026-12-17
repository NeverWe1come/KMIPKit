package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.kmipkit.Pool;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/**
 * The example application (bindings/java-spring-boot/examples) compiles with
 * every warning an error, and runs against the fake server in a Java of its
 * own, its settings on the command line as a reader gives them.
 */
class ExamplesTest {
    @Test
    void theExampleApplication() throws Exception {
        Path examples = TestServer.repository().resolve("bindings/java-spring-boot/examples/src/main");
        // The example's own pom, which this test does not run, can be read.
        javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(examples.resolve("../../pom.xml").normalize().toFile());
        Path classes = Files.createTempDirectory("kmipkit-spring-example");
        int compiled = ToolProvider.getSystemJavaCompiler().run(null, null, null, "-Xlint:all,-processing", "-Werror",
            "-cp", System.getProperty("java.class.path"), "-d", classes.toString(),
            examples.resolve("java/example/KmipKitExample.java").toString());
        assertThat(compiled).isZero();
        Files.copy(examples.resolve("resources/application.yml"), classes.resolve("application.yml"));

        TestServer server = TestServer.get();
        String[] key = new String[1];
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .withPropertyValues(server.properties().toArray(String[]::new))
            .run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        List<String> command = new ArrayList<>(List.of(
            ProcessHandle.current().info().command().orElse("java"),
            "--enable-native-access=ALL-UNNAMED",
            "-Dkmipkit.library.path=" + System.getProperty("kmipkit.library.path"),
            "-cp", classes + File.pathSeparator + System.getProperty("java.class.path"),
            "example.KmipKitExample", "--kmipkit.envelope.key=" + key[0]));
        server.properties().forEach(property -> command.add("--" + property));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor(60, TimeUnit.SECONDS)).isTrue();
        assertThat(process.exitValue()).as(output).isZero();
        assertThat(output).contains("the server speaks KMIP [").contains("bytes, opened: hello");
    }
}
