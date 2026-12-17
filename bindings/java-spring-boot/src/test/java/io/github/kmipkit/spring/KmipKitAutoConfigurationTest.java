package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** The starter in a context of Spring, against the fake server. */
class KmipKitAutoConfigurationTest {
    private static ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .withPropertyValues(TestServer.get().properties().toArray(String[]::new));
    }

    static String aesKey(Pool pool) {
        try (Client client = pool.get()) {
            String key = client.createAesKey(256)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier().text();
            client.activate(key).send();
            return key;
        }
    }

    @Test
    void theContextStartsWithTheProperties() {
        runner().run(context -> {
            assertThat(context).hasSingleBean(ClientOptions.class).hasSingleBean(Pool.class)
                .doesNotHaveBean(Envelope.class).doesNotHaveBean(Guard.class);
            try (Client client = context.getBean(Pool.class).get()) {
                assertThat(client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions()).isNotEmpty();
            }
        });
    }

    @Test
    void theProgramsOwnBeansAndCustomizersWin() {
        ClientOptions mine = new ClientOptions().host("localhost").port(TestServer.get().port);
        runner().withBean(ClientOptions.class, () -> mine).run(context ->
            assertThat(context.getBean(ClientOptions.class)).isSameAs(mine));
        runner().withBean(KmipKitOptionsCustomizer.class, () -> options -> options.serverName("from-code"))
            .run(context -> assertThat(context.getBean(ClientOptions.class).toString()).contains("from-code"));
    }

    @Test
    void thePoolIsClosedWithTheContext() {
        Pool[] pool = new Pool[1];
        runner().run(context -> pool[0] = context.getBean(Pool.class));
        assertThatThrownBy(pool[0]::get).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void health() {
        runner().withPropertyValues("kmipkit.username=someone", "kmipkit.password=very-secret").run(context -> {
            Health health = context.getBean(KmipKitHealthIndicator.class).health();
            assertThat(health.getStatus()).isEqualTo(Status.UP);
        });
        // Down: nothing listens there; and the password is nowhere.
        runner().withPropertyValues("kmipkit.port=1", "kmipkit.password=very-secret", "kmipkit.username=someone")
            .run(context -> {
                Health health = context.getBean(KmipKitHealthIndicator.class).health();
                assertThat(health.getStatus()).isEqualTo(Status.DOWN);
                assertThat(health.toString()).doesNotContain("very-secret");
                assertThat(context.getBean(KmipKitProperties.class).toString()).doesNotContain("very-secret");
            });
        runner().withPropertyValues("management.health.kmipkit.enabled=false").run(context ->
            assertThat(context).doesNotHaveBean(KmipKitHealthIndicator.class));
    }

    @Test
    void wrongSettingsSayWhich() {
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .run(context -> assertThat(context).getFailure().hasStackTraceContaining("kmipkit.host: not set"));
        runner().withPropertyValues("kmipkit.transport=carrier-pigeon").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.transport: carrier-pigeon"));
        runner().withPropertyValues("kmipkit.kmip-version=1.4").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.kmip-version: 1.4"));
        runner().withPropertyValues("kmipkit.profile=Nobody KMS 1.0.0").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.profile:"));
        runner().withPropertyValues("kmipkit.key=").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.key: not set"));
        runner().withPropertyValues("kmipkit.pool.size=0").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.pool.size"));
        runner().withPropertyValues("kmipkit.port=1", "kmipkit.pool.connect-at-start=true").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.pool.connect-at-start: cannot connect"));
        runner().withPropertyValues("kmipkit.pool.connect-at-start=true").run(context ->
            assertThat(context).hasNotFailed());
    }

    @Test
    void theEnvelope() {
        String[] key = new String[1];
        runner().run(context -> key[0] = aesKey(context.getBean(Pool.class)));
        byte[] context = "table=users".getBytes(StandardCharsets.UTF_8);
        runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(spring -> {
            Envelope envelope = spring.getBean(Envelope.class);
            try (Client client = spring.getBean(Pool.class).get()) {
                byte[] sealed = envelope.seal(client, "hello".getBytes(StandardCharsets.UTF_8), context);
                assertThat(new String(envelope.open(client, sealed, context), StandardCharsets.UTF_8)).isEqualTo("hello");
            }
        });
    }

    @Test
    void agility(@TempDir Path folder) throws Exception {
        Path policy = Files.writeString(folder.resolve("payments.yaml"), "format: 1\nname: payments\nserial: 1\n"
            + "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [DES]\n");
        runner().withPropertyValues("kmipkit.agility.policy=" + policy).run(context -> {
            assertThat(context).hasSingleBean(Guard.class);
            assertThat(context).hasBean("kmipKitGuardCustomizer");
        });
        runner().withPropertyValues("kmipkit.agility.policy=" + policy, "kmipkit.agility.mode=loud").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.agility.mode: loud"));
        runner().withPropertyValues("kmipkit.agility.policy=" + folder.resolve("none.yaml")).run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.agility.policy:"));
    }
}
