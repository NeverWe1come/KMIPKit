package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The package against the fake server, as the C tests of kmipkit-agility-ffi do. */
class AgilityTest {
    static final String POLICY = """
        format: 1
        name: payments
        serial: 7
        recipes:
          payments-dek:
            object_type: Symmetric Key
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 256
          payments-signing:
            object_type: Key Pair
            attributes:
              Cryptographic Algorithm: RSA
              Cryptographic Length: 3072
        rules:
          - rule: no-short-aes
            field: Cryptographic Length
            deny: [128]
        """;

    static String version(int serial, String denied) {
        return "format: 1\nname: payments\nserial: " + serial + "\n"
            + "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [" + denied + "]\n";
    }

    static CreateRequest aes(int length) {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length));
    }

    @Test
    void policies() {
        try (Policy policy = Policy.fromYaml(POLICY)) {
            assertEquals("payments", policy.name());
            assertEquals(7, policy.serial());
            assertEquals(16, policy.version().length());
            assertFalse(policy.deprecated());
            assertEquals(List.of("payments-dek", "payments-signing"), policy.recipes());
        }
        AgilityException invalid = assertThrows(AgilityException.class,
            () -> Policy.fromYaml("format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n"));
        assertEquals(AgilityException.INVALID_POLICY, invalid.status());
        assertTrue(invalid.line() > 0, invalid.getMessage());
        assertEquals(AgilityException.IO,
            assertThrows(AgilityException.class, () -> Policy.fromFile(Path.of("/nonexistent/kmipkit.yaml"))).status());
        Policy closed = Policy.fromYaml(POLICY);
        closed.close();
        closed.close();
        assertThrows(IllegalStateException.class, () -> Guard.of(closed, Mode.ENFORCE));
    }

    static String pem(String kind, byte[] der) {
        return "-----BEGIN " + kind + "-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
            + "\n-----END " + kind + "-----\n";
    }

    @Test
    void signatures() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        KeyPair other = generator.generateKeyPair();
        try (SigningKey signing = SigningKey.fromPem(
                 pem("PRIVATE KEY", pair.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey trusted = TrustedKey.fromPem(
                 pem("PUBLIC KEY", pair.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey stranger = TrustedKey.fromPem(
                 pem("PUBLIC KEY", other.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII))) {
            String signed = signing.sign(POLICY);
            try (Policy policy = Policy.fromSignedYaml(signed, List.of(trusted))) {
                assertEquals("payments", policy.name());
            }
            AgilityException refused = assertThrows(AgilityException.class,
                () -> Policy.fromSignedYaml(signed, List.of(stranger)));
            assertEquals(AgilityException.INVALID_POLICY, refused.status(), refused.getMessage());
            assertEquals(AgilityException.INVALID_POLICY, assertThrows(AgilityException.class,
                () -> Policy.fromSignedYaml(POLICY, List.of(trusted))).status());
        }
        assertEquals(AgilityException.SIGNATURE, assertThrows(AgilityException.class,
            () -> SigningKey.fromPem("not a key".getBytes(StandardCharsets.US_ASCII))).status());
    }

    @Test
    void theGuard() {
        TestServer server = TestServer.get();
        List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
        try (Policy policy = Policy.fromYaml(POLICY);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(server.options().requestHook(guard.hook()))) {
            guard.onFinding(findings::add);
            assertEquals(Mode.ENFORCE, guard.mode());
            assertEquals(PolicyTag.APPLICATION_SPECIFIC_INFORMATION, guard.tag());

            // Allowed, and marked.
            String allowed = client.send(aes(256)).uniqueIdentifier().text();
            assertTrue(marked(client, allowed));

            // Refused by the rule: nothing is sent.
            KmipException refused = assertThrows(KmipException.class, () -> client.send(aes(128)));
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused.getMessage().contains("no-short-aes"), refused.getMessage());
            assertEquals(1, findings.size());
            Finding finding = findings.get(0);
            assertEquals(Finding.Kind.REFUSED, finding.kind());
            assertEquals("payments", finding.policy());
            assertEquals("no-short-aes", finding.rule());
            assertEquals(Operation.CREATE, finding.operation());
            assertTrue(finding.enforced());

            // Warn mode: sent as written, and reported.
            guard.setMode(Mode.WARN);
            client.send(aes(128));
            assertEquals(2, findings.size());
            assertFalse(findings.get(1).enforced());

            // Without a listener, nothing is told.
            guard.onFinding(null);
            client.send(aes(128));
            assertEquals(2, findings.size());
            guard.setMode(Mode.ENFORCE);

            // A key by recipe, with the recipe in its mark.
            Created created = guard.createKey(client, "payments-dek", "orders");
            assertNull(created.publicKey());
            assertTrue(marked(client, created.uniqueIdentifier()));

            // A recipe no policy has: refused before anything is sent.
            assertEquals(AgilityException.REFUSED, assertThrows(AgilityException.class,
                () -> guard.createKey(client, "nothing", "x")).status());

            // A pair, to send another way.
            KeyRequest pair = guard.keyRequest("payments-signing", "signer", KmipVersion.V2_1);
            KeyRequest.Pair asked = assertInstanceOf(KeyRequest.Pair.class, pair);
            assertNotNull(asked.createKeyPair().commonAttributes());

            // The policy in force, and another one.
            List<Policy> inForce = guard.policies();
            assertEquals(List.of("payments"), inForce.stream().map(Policy::name).toList());
            inForce.forEach(Policy::close);
            try (Policy other = Policy.fromYaml(version(1, "DES"))) {
                guard.setPolicy(other);
            }
            client.send(aes(128));

            // The mark elsewhere, or nowhere.
            guard.setTag(PolicyTag.OFF);
            assertFalse(marked(client, client.send(aes(256)).uniqueIdentifier().text()));
            assertEquals(PolicyTag.OFF, guard.tag());
        }
    }

    /** Whether the object {@code id} has the mark of the policies. */
    static boolean marked(Client client, String id) {
        // The fake server writes one attribute against KMIP: kept apart.
        Attributes attributes = client.send(new GetAttributesRequest().uniqueIdentifier(id)
                .attributeReferences(List.of(
                    Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.APPLICATION_SPECIFIC_INFORMATION))),
            new Call().unreadableAttributes(UnreadableAttributes.KEEP)).attributes();
        for (Item item : attributes.all(Tag.APPLICATION_SPECIFIC_INFORMATION)) {
            if (item.toString().contains(Guard.TAG_NAMESPACE)) {
                return true;
            }
        }
        return false;
    }

    static void write(Path folder, String text) throws Exception {
        Path temporary = folder.resolve(".payments.yaml.new");
        Files.writeString(temporary, text);
        Files.move(temporary, folder.resolve("payments.yaml"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    @Test
    void theStore(@TempDir Path folder) throws Exception {
        write(folder, version(1, "DES"));
        List<Change> told = Collections.synchronizedList(new ArrayList<>());
        try (Store store = Store.of(Source.folder(folder))) {
            store.onChange(told::add);
            try (Guard guard = store.guard(Mode.ENFORCE)) {
                assertEquals(1, told.size());
                assertEquals(Change.Kind.APPLIED, told.get(0).kind());
                List<Stored> stored = store.policies();
                assertEquals("payments", stored.get(0).policy().name());
                assertEquals(64, stored.get(0).fingerprint().length());
                stored.forEach(held -> held.policy().close());

                assertEquals(List.of(), store.refresh());
                write(folder, version(2, "DES, 3DES"));
                List<Change> changes = store.refresh();
                assertEquals(1, changes.size());
                assertEquals(Change.Kind.APPLIED, changes.get(0).kind());
                assertEquals(2, serial(guard));

                write(folder, "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n");
                assertEquals(Change.Kind.INVALID, store.refresh().get(0).kind());
                assertEquals(2, serial(guard));
                store.onChange(null);
                write(folder, version(4, "DES"));
                store.refresh();
                assertEquals(3, told.size());
            }
        }

        // A folder that does not exist: the first guard says so.
        try (Store store = Store.builder(Source.folder(folder.resolve("nothing")))
                 .whenUnavailable(Store.Unavailable.REFUSE).build()) {
            assertEquals(AgilityException.UNAVAILABLE,
                assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE)).status());
        }
        // A source given to a store cannot be used again.
        Source source = Source.folder(folder);
        Store.of(source).close();
        assertThrows(IllegalStateException.class, () -> Store.of(source));
        // A profile that does not exist.
        assertEquals(AgilityException.CONFIGURATION, assertThrows(AgilityException.class,
            () -> Source.central(new Connection("localhost").profile("Nothing", "1"))).status());
    }

    static long serial(Guard guard) {
        List<Policy> policies = guard.policies();
        try {
            return policies.isEmpty() ? 0 : policies.get(0).serial();
        } finally {
            policies.forEach(Policy::close);
        }
    }

    @Test
    void theCentralServer(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        write(folder, version(1, "DES"));
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        assertEquals(List.of(), Admin.validate(folder, null, List.of(), null));
        assertFalse(Admin.validate(folder.resolve("nothing"), null, List.of(), null).isEmpty());

        try (CentralServer central = CentralServer.builder(folder, server.file("server.pem"),
                 server.file("server.key"), server.file("ca.pem")).address("127.0.0.1:0").start();
             Store store = Store.of(Source.central(new Connection("localhost").port(central.port())
                 .caFile(server.file("ca.pem"))
                 .identityFiles(server.file("client.pem"), server.file("client.key"))));
             Guard guard = store.guard(Mode.ENFORCE)) {
            assertTrue(central.address().startsWith("127.0.0.1:"), central.address());
            assertEquals(1, serial(guard));

            // Deprecated: no longer applied.
            Path written = Admin.deprecate(folder, "payments", null);
            assertEquals("payments.yaml", written.getFileName().toString());
            assertEquals(List.of("payments"), central.refresh());
            store.refresh();
            assertEquals(0, serial(guard));

            // Restored: applied again, a later serial.
            Admin.restore(folder, "payments", null);
            assertEquals(List.of("payments"), central.refresh());
            store.refresh();
            assertEquals(3, serial(guard));

            assertEquals(AgilityException.FAILED, assertThrows(AgilityException.class,
                () -> Admin.deprecate(folder, "nothing", null)).status());
            String status = central.status();
            assertTrue(status.contains("\"payments\"") && status.contains("client"), status);
        }
    }

    @Test
    void listenersAreReplacedAndAClosedGuardRefuses() {
        TestServer server = TestServer.get();
        List<Finding> first = Collections.synchronizedList(new ArrayList<>());
        List<Finding> second = Collections.synchronizedList(new ArrayList<>());
        Guard guard;
        try (Policy policy = Policy.fromYaml(POLICY)) {
            guard = Guard.of(policy, Mode.ENFORCE);
        }
        try (Client client = Client.connect(server.options().requestHook(guard.hook()))) {
            guard.onFinding(first::add);
            guard.onFinding(second::add);
            assertThrows(KmipException.class, () -> client.send(aes(128)));
            assertEquals(List.of(0, 1), List.of(first.size(), second.size()));

            // Closed, it refuses everything: the policies are always followed.
            guard.close();
            KmipException refused = assertThrows(KmipException.class, () -> client.send(aes(256)));
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused.getMessage().contains("closed"), refused.getMessage());
        }
    }

    @Test
    void aStoreReadsOnItsOwnAndItsGuardsKeepIt(@TempDir Path folder) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        Path policies = Files.createDirectory(folder.resolve("policies"));
        Path serials = folder.resolve("serials.json");
        try (SigningKey signing = SigningKey.fromPem(
                 pem("PRIVATE KEY", pair.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey trusted = TrustedKey.fromPem(
                 pem("PUBLIC KEY", pair.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             Policy floor = Policy.fromYaml(version(1, "DES"))) {
            write(policies, signing.sign(version(1, "DES")));
            // Nothing but the guard holds the store: it still reads every 20 ms.
            Guard guard = Store.builder(Source.folder(policies))
                .every(Duration.ofMillis(20))
                .floor(floor)
                .signedBy(List.of(trusted))
                .reconnect(Duration.ofSeconds(1), Duration.ofSeconds(2))
                .rememberSerials(serials)
                .build()
                .guard(Mode.ENFORCE);
            System.gc();
            write(policies, signing.sign(version(2, "DES")));
            long deadline = System.nanoTime() + 10_000_000_000L;
            while (serial(guard) != 2 && System.nanoTime() < deadline) {
                Thread.sleep(20);
                System.gc();
            }
            assertEquals(2, serial(guard));
            assertTrue(Files.readString(serials).contains("payments"));
            guard.close();
        }
    }

    @Test
    void theOptionsOfACentralServerArrive(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        Path policies = Files.createDirectory(folder.resolve("policies"));
        Path elsewhere = Files.createDirectory(folder.resolve("elsewhere"));
        write(policies, version(1, "DES"));
        Path clients = elsewhere.resolve("who.yaml");
        Files.writeString(clients, "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        try (CentralServer central = CentralServer.builder(policies, server.file("server.pem"),
                 server.file("server.key"), server.file("ca.pem"))
                 .address("127.0.0.1:0")
                 .every(Duration.ofSeconds(30))
                 .pingEvery(Duration.ofSeconds(30))
                 .clients(clients)
                 .state(elsewhere.resolve("state"))
                 .handshakes(4, 2)
                 .handshakeTimeout(Duration.ofSeconds(2))
                 .maxConnections(8)
                 .start()) {
            assertFalse(central.status().isEmpty());
        }
        assertTrue(Files.isRegularFile(elsewhere.resolve("state").resolve("status.json")));
    }
}
