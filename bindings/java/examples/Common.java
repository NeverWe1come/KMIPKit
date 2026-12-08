import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.Event;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * What every example shares: where the server is, and what to do when a
 * call fails. Not an example itself.
 *
 * <p>The server is named with environment variables, so that the examples
 * run against any KMIP server without editing them:
 *
 * <pre>
 * KMIP_HOST              Host name of the server.            localhost
 * KMIP_PORT              Port.                               5696
 * KMIP_CA                PEM file with the authority that    the system's
 *                        signed the server's certificate.
 * KMIP_CERT, KMIP_KEY    PEM files with the client           none
 *                        certificate and its key.
 * KMIP_TRACE             Set to anything to print every      off
 *                        message exchanged.
 * </pre>
 */
final class Common {
    private Common() {}

    /** An example: what it does with a connected client. */
    interface Example {
        void run(Client client);
    }

    /** A variable of the environment, or null if it is not set or is empty. */
    static String variable(String name) {
        String value = System.getenv(name);
        return value == null || value.isEmpty() ? null : value;
    }

    /** The trace function of KMIP_TRACE: every event, as text, to stderr. */
    static void trace(Event event) {
        System.err.println(event.text());
    }

    /**
     * How to connect to the server the environment names. Connect.java does
     * the same step by step.
     */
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
            options.port(port(port));
        }
        if (variable("KMIP_TRACE") != null) {
            options.trace(Common::trace);
        }
        return options;
    }

    /** KMIP_PORT as a number, or the program ends saying why. */
    static int port(String text) {
        try {
            int port = Integer.parseInt(text);
            if (port > 0 && port < 65536) {
                return port;
            }
        } catch (NumberFormatException notANumber) {
            // Said below.
        }
        System.err.println("KMIP_PORT is not a port number: " + text);
        System.exit(2);
        return 0;
    }

    /**
     * The name the specification gives to a value of the enumeration that
     * the tag holds ("Create" for Tag.OPERATION and Operation.CREATE), or "?"
     * for a value the standard does not define (a vendor's own).
     */
    static String nameOf(int tag, int value) {
        String name = Kmip.valueName(tag, value);
        return name != null ? name : "?";
    }

    /** The names of the values of a list, separated by commas. */
    static String names(int tag, List<Integer> values) {
        List<String> names = new ArrayList<>();
        for (int value : values == null ? List.<Integer>of() : values) {
            names.add(nameOf(tag, value));
        }
        return String.join(", ", names);
    }

    /**
     * Says why a call failed: the kind of error, what happened, what the
     * server gave as its reason if it was the server that refused, and, when
     * the library knows, what may fix it. Gives the exit code.
     */
    static int report(KmipException error) {
        System.err.println("error (" + error.kind() + "): " + error.getMessage());
        if (error.resultReason() != 0) {
            System.err.println("result reason: " + nameOf(Tag.RESULT_REASON, error.resultReason()));
        }
        if (error.hint() != null) {
            System.err.println("hint: " + error.hint());
        }
        return 1;
    }

    /** Connects and runs an example, reporting its error if it fails; the exit code. */
    static int run(Example example) {
        try (Client client = Client.connect(options())) {
            example.run(client);
        } catch (KmipException error) {
            return report(error);
        }
        return 0;
    }

    /** A name no other run of the examples uses. */
    static String uniqueName(String what) {
        return "kmipkit-example-" + what + "-" + ProcessHandle.current().pid();
    }

    /**
     * Why an object is revoked: the <em>Revocation Reason</em> structure,
     * built as an item. The examples always give the same code.
     */
    static Item revocationReason(String message) {
        Item reason = Item.structure(Tag.REVOCATION_REASON,
            Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.CESSATION_OF_OPERATION));
        return message == null ? reason : reason.with(Item.text(Tag.REVOCATION_MESSAGE, message));
    }

    /**
     * Creates an AES key of 256 bits called {@code name} that may do what
     * {@code usage} says (CryptographicUsageMask), and gives its identifier.
     * KeyLifecycle.java does the same step by step.
     */
    static String createAesKey(Client client, String name, int usage) {
        Attributes attributes = new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addName(name)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
        return client.create(new CreateRequest()
                .objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(attributes))
            .uniqueIdentifier().text();
    }

    /**
     * Removes an object from the server whatever state it is in, so that an
     * example leaves nothing behind. KeyLifecycle.java explains the steps.
     * Null is accepted: an object that was never created.
     */
    static void retire(Client client, String identifier) {
        if (identifier == null) {
            return;
        }
        try {
            client.revoke(new RevokeRequest()
                .uniqueIdentifier(identifier)
                .revocationReason(revocationReason(null)));
        } catch (KmipException notActive) {
            // Only an active object needs revoking: the result does not matter.
        }
        try {
            client.destroy(new DestroyRequest().uniqueIdentifier(identifier));
        } catch (KmipException error) {
            System.err.println("could not destroy " + identifier + ": " + error.getMessage());
        }
    }
}
