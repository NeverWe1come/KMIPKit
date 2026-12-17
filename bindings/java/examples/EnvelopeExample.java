import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.SealedInfo;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Envelope encryption: seal data here with a key of its own, used once,
 * that a key of the KMS protects. The KMS sees 32 bytes per message, never
 * the data, and its key never leaves it.
 *
 * <p>The context ("table=users;column=iban") is not stored: data opens only
 * with the context it was sealed with. docs/envelope.md says when to use
 * this, and how.
 */
public final class EnvelopeExample {
    private EnvelopeExample() {}

    static void example(Client client, String key) {
        byte[] iban = "ES91 2100 0418 4502 0005 1332".getBytes(StandardCharsets.UTF_8);
        byte[] context = "table=users;column=iban".getBytes(StandardCharsets.UTF_8);
        try (Envelope envelope = new Envelope(key)) {
            // One Encrypt of the KMS: it encrypts the data key, not the data.
            byte[] sealed = envelope.seal(client, iban, context);
            // What the sealed data says of itself, without the KMS.
            SealedInfo info = Envelope.info(sealed);
            String named = info.key().equals(key) ? "created here" : info.key();
            System.out.println(iban.length + " bytes sealed to " + sealed.length + ", under the KMS key " + named);

            // One Decrypt of the KMS. The array is the program's to erase.
            byte[] opened = envelope.open(client, sealed, context);
            System.out.println("opened: " + new String(opened, StandardCharsets.UTF_8));
            Arrays.fill(opened, (byte) 0);

            // With another context it does not open.
            try {
                envelope.open(client, sealed, "table=users;column=name".getBytes(StandardCharsets.UTF_8));
                throw new IllegalStateException("sealed data opened with another context");
            } catch (KmipException moved) {
                if (moved.kind() != ErrorKind.INTEGRITY) {
                    throw moved;
                }
                System.out.println("with another context: " + moved.kind());
            }
        }
    }

    static void withKey(Client client) {
        String key = Common.createAesKey(client, Common.uniqueName("envelope"),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
        try {
            client.activate(key).send();
            example(client, key);
        } finally {
            Common.retire(client, key);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(EnvelopeExample::withKey));
    }
}
