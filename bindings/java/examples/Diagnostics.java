import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.Event;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;

/**
 * Find out why something does not work: see the messages, check a request
 * before sending it, and read what an error suggests.
 *
 * <p>This example writes its requests in the request form: an object per
 * operation with a setter per field of KMIP ({@code new CreateRequest()...}),
 * given to the client. The other examples start the same requests with a
 * shortcut ({@code client.createAesKey(256).name(...)}), which builds the same
 * object. The request form reaches every field of every operation: it is
 * the one for a field no shortcut covers, an operation that has no shortcut
 * (Query, Export, Derive Key...), and code that handles requests of any
 * operation ({@code client.send(request)}).
 */
public final class Diagnostics {
    private Diagnostics() {}

    /**
     * 1. A trace: every message, as it is exchanged. The text has no secrets
     * in it (keys, data and passwords are shown as their size), so it can go
     * to a log. The function is called by the thread that uses the client.
     */
    static void trace(Event event) {
        System.err.println(event.text() + "\n");
    }

    static void example(Client client) {
        Attributes attributes = new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addName(Common.uniqueName("diagnostics"))
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT);
        CreateRequest create = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes);

        // 2. A request can be seen and checked before it is sent. The preview
        //    is the message as it would travel; validating says whether it can
        //    be written in the KMIP version of the connection. (A shortcut
        //    has the same: client.createAesKey(256).preview() and .validate().)
        System.out.println("--- what would be sent ---\n" + client.previewRequest(create));
        client.validateRequest(create);
        String key = client.send(create).uniqueIdentifier().text();
        try {
            // Something this version of KMIP does not have is found without
            // the server: before KMIP 3.0 an object cannot be fetched by its name.
            GetRequest byName = new GetRequest().uniqueIdentifier(Id.name("backups"));
            try {
                client.validateRequest(byName);
            } catch (KmipException refusal) {
                System.out.println("--- not valid in KMIP " + client.version() + " ---\n"
                    + refusal.getMessage() + "\n");
            }

            // 3. An error says what happened; its hint, when there is one,
            //    what to try. The trace has printed both already.
            try {
                client.get(new GetRequest().uniqueIdentifier("there is no such object"));
            } catch (KmipException refusal) {
                System.out.println("--- an error ---\n" + refusal.getMessage());
                if (refusal.hint() != null) {
                    System.out.println("hint: " + refusal.hint());
                }
                // Errors are data, too: a program can tell them apart.
                System.out.println("kind: " + refusal.kind());
                if (refusal.kind() == ErrorKind.SERVER) {
                    System.out.println("result reason: " + Common.nameOf(Tag.RESULT_REASON, refusal.resultReason()));
                }
                System.out.println("connection failure: " + refusal.isConnectionFailure());
            }

            // 4. A response keeps the message it was read from, exactly as it
            //    arrived, for when even the trace is not enough.
            GetResponse got = client.get(new GetRequest().uniqueIdentifier(key));
            int length = got.rawTtlv() == null ? 0 : got.rawTtlv().length;
            System.out.println("\n--- the raw response: " + length + " bytes of TTLV ---");
        } finally {
            Common.retire(client, key);
        }
    }

    public static void main(String[] arguments) {
        ClientOptions options = Common.options().trace(Diagnostics::trace);
        try (Client client = Client.connect(options)) {
            example(client);
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
