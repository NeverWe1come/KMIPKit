import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Client;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Encrypt and decrypt with a key that never leaves the server.
 *
 * <p>The program sends the data and gets the ciphertext back; it never sees
 * the key. This is what a KMS is for: nothing that runs the program can leak
 * the key, and the server decides who may use it.
 */
public final class Encrypt {
    private Encrypt() {}

    /**
     * How to encrypt: AES in GCM mode, which also authenticates the data.
     * Cryptographic Parameters is built as an item, field by field, in any
     * order: the library writes the fields as the specification orders them.
     */
    static Item gcm() {
        return Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
            Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES));
    }

    static void example(Client client, String key) {
        Item parameters = gcm();
        byte[] plaintext = "the invoice of March".getBytes(StandardCharsets.UTF_8);
        // Data that is authenticated but not encrypted: decrypting with other
        // additional data fails.
        byte[] context = "customer 42".getBytes(StandardCharsets.UTF_8);

        EncryptResponse encrypted = client.encrypt(new EncryptRequest()
            .uniqueIdentifier(key)
            .cryptographicParameters(parameters)
            .data(plaintext)
            .authenticatedEncryptionAdditionalData(context));
        // Three things come back, and all three are needed to decrypt: store
        // them together. None of them is secret.
        byte[] ciphertext = encrypted.data();
        byte[] iv = encrypted.ivCounterNonce();
        byte[] tag = encrypted.authenticatedEncryptionTag();
        if (ciphertext == null || iv == null || tag == null) {
            throw new IllegalStateException("the server did not return the ciphertext, an IV and a tag");
        }
        System.out.println(plaintext.length + " bytes encrypted to " + ciphertext.length
            + " (IV " + iv.length + " bytes, tag " + tag.length + " bytes)");

        DecryptRequest decrypt = new DecryptRequest()
            .uniqueIdentifier(key)
            .cryptographicParameters(parameters)
            .data(ciphertext)
            .ivCounterNonce(iv)
            .authenticatedEncryptionTag(tag)
            .authenticatedEncryptionAdditionalData(context);
        DecryptResponse decrypted = client.decrypt(decrypt);
        // The plaintext is a secret: a response does not print it (its
        // toString says only how many bytes), and the library erased its own
        // copy when it was read.
        if (!Arrays.equals(decrypted.data(), plaintext)) {
            throw new IllegalStateException("the server did not return the plaintext");
        }
        System.out.println("decrypted: " + new String(decrypted.data(), StandardCharsets.UTF_8));

        // With another context the server refuses: the data was tampered with.
        try {
            client.decrypt(decrypt.authenticatedEncryptionAdditionalData(
                "customer 43".getBytes(StandardCharsets.UTF_8)));
            throw new IllegalStateException("with another context: accepted");
        } catch (KmipException refusal) {
            System.out.println("with another context: refused (" + refusal.getMessage() + ")");
        }
    }

    static void withKey(Client client) {
        String key = Common.createAesKey(client, Common.uniqueName("encrypt"),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
        try {
            client.activate(new ActivateRequest().uniqueIdentifier(key));
            example(client, key);
        } finally {
            Common.retire(client, key);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(Encrypt::withKey));
    }
}
