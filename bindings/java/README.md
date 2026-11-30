# KMIPKit Java Bindings (JNI)

Idiomatic Java 17+ API backed by `libkmipkit_ffi` via a thin C++ JNI bridge (`kmipkit_jni`). All native resources implement `AutoCloseable` for deterministic zeroization via `try-with-resources`.

* **[Installation (Gradle / Maven)](docs/installation.md)**
* **[Native Library Loading & Ownership](docs/native-library.md)**
* **[Testing & Parity Verification](docs/testing.md)**

## Quick Example

Create an AES-256 key with the fluent builder (`KmipClient.request()`) and activate it:

```java
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItemResult;
import org.kmipkit.extensions.ClientConfiguration;
import org.kmipkit.extensions.ClientExtensionRegistry;
import org.kmipkit.extensions.ExtensionRegistryLimits;
import org.kmipkit.extensions.TransportConfiguration;
import org.kmipkit.extensions.TransportConfiguration.Encoding;
import org.kmipkit.extensions.TransportConfiguration.Timeout;
import org.kmipkit.extensions.TransportConfiguration.TransportInput;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.protocol.KeyUsage;
import org.kmipkit.protocol.KmipValues;
import org.kmipkit.ttlv.CodecLimits;

public final class JavaExample {
    public static void main(String[] args) throws Exception {
        Timeout fiveSeconds = Timeout.bounded(Duration.ofSeconds(5));
        try (ClientExtensionRegistry registry =
                        ClientExtensionRegistry.create(List.of(), ExtensionRegistryLimits.defaults());
                ClientConfiguration configuration = ClientConfiguration.create(registry);
                TransportConfiguration transport = TransportConfiguration.builder()
                        .rawTls("kms.internal.example.com", 5696)
                        .clientIdentity(
                                List.of(TransportInput.file(Path.of("/etc/kmip/client.crt"), Encoding.PEM)),
                                TransportInput.file(Path.of("/etc/kmip/client.key"), Encoding.PEM))
                        .trustCertificates(
                                List.of(TransportInput.file(Path.of("/etc/kmip/ca.crt"), Encoding.PEM)))
                        .timeouts(fiveSeconds, fiveSeconds, fiveSeconds,
                                Timeout.bounded(Duration.ofSeconds(15)))
                        .build();
                KmipClient client = KmipClient.create(configuration, transport)) {
            CodecLimits limits = CodecLimits.defaults();
            UniqueIdentifier keyId;
            try (ClientBatchItemResult created = client.request().createSymmetricKey()
                    .algorithm(KmipValues.CryptographicAlgorithm.AES)
                    .length(256)
                    .usageMask(KeyUsage.ENCRYPT, KeyUsage.DECRYPT)
                    .name("java-app-dek")
                    .executeOne(limits)) {
                keyId = created.createResponse().orElseThrow().uniqueIdentifier();
            }
            client.activateById(keyId, limits).close();
        }
    }
}
```
