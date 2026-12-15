import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * What the examples share: how to connect to the server the environment
 * names, as the examples of the core do (KMIP_HOST, KMIP_PORT, KMIP_CA,
 * KMIP_CERT, KMIP_KEY), a unique name, and how to leave nothing behind.
 */
final class Common {
    private Common() {}

    /** A variable of the environment, or null if it is not set or is empty. */
    static String variable(String name) {
        String value = System.getenv(name);
        return value == null || value.isEmpty() ? null : value;
    }

    /** A variable that must be set, as a path; the program ends if it is not. */
    static Path required(String name) {
        String value = variable(name);
        if (value == null) {
            System.err.println("error: " + name + " is not set");
            System.exit(1);
        }
        return Path.of(value);
    }

    /** How to connect to the server the environment names. */
    static ClientOptions options() {
        String host = variable("KMIP_HOST");
        ClientOptions options = new ClientOptions().host(host != null ? host : "localhost");
        String ca = variable("KMIP_CA");
        if (ca != null) {
            options.caFile(Path.of(ca));
        }
        String certificate = variable("KMIP_CERT");
        String key = variable("KMIP_KEY");
        if (certificate != null && key != null) {
            options.certificateFile(Path.of(certificate)).keyFile(Path.of(key));
        }
        String port = variable("KMIP_PORT");
        if (port != null) {
            options.port(Integer.parseInt(port));
        }
        return options;
    }

    /**
     * {@code text} with its control and format characters escaped: text of
     * another program or of a KMS may hold anything, and it goes to a
     * terminal.
     */
    static String escaped(String text) {
        return Pattern.compile("[\\p{C}\\p{Zl}\\p{Zp}]").matcher(text)
            .replaceAll(found -> String.format("\\\\u{%x}", found.group().codePointAt(0)));
    }

    /** A name no other run of the example has. */
    static String uniqueName(String what) {
        return "kmipkit-example-" + what + "-" + ProcessHandle.current().pid();
    }

    /** A symmetric key of {@code algorithm}, written by the program, not by a recipe. */
    static CreateRequest symmetricKey(int algorithm, int length) {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length));
    }

    /** Removes an object from the server whatever state it is in; null is accepted. */
    static void retire(Client client, String identifier) {
        if (identifier == null) {
            return;
        }
        try {
            client.retire(identifier, Structures.revocationReason(
                RevocationReasonCode.CESSATION_OF_OPERATION, null)).send();
        } catch (KmipException error) {
            System.err.println("could not destroy " + identifier + ": " + error.getMessage());
        }
    }
}
