import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.Item;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignResponse;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.ValidityIndicator;
import java.nio.charset.StandardCharsets;

/** Sign with a private key that never leaves the server, and verify the signature. */
public final class Sign {
    private Sign() {}

    /**
     * RSASSA-PSS with SHA-256. Saying it in every request, instead of relying
     * on what the server does by default, gives the same signature scheme on
     * every server.
     */
    static Item pss() {
        return Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
            Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
            Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA));
    }

    /** Whether {@code signature} is the signature of {@code data}, as the server says. */
    static boolean verify(Client client, String publicKey, Item parameters, byte[] data, byte[] signature) {
        return client.signatureVerify(new SignatureVerifyRequest()
                .uniqueIdentifier(publicKey)
                .cryptographicParameters(parameters)
                .data(data)
                .signatureData(signature))
            .validityIndicator() == ValidityIndicator.VALID;
    }

    static void example(Client client, String privateKey, String publicKey) {
        client.activate(new ActivateRequest().uniqueIdentifier(privateKey));
        client.activate(new ActivateRequest().uniqueIdentifier(publicKey));
        Item parameters = pss();
        byte[] document = "pay 100 to Ana".getBytes(StandardCharsets.UTF_8);

        SignResponse signed = client.sign(new SignRequest()
            .uniqueIdentifier(privateKey)
            .cryptographicParameters(parameters)
            .data(document));
        if (signed.signatureData() == null) {
            throw new IllegalStateException("the server did not return the signature");
        }
        System.out.println("signature of " + signed.signatureData().length + " bytes");

        // Anyone with the public key can verify: here the server does. (The
        // public key can also be fetched with Get and used locally.)
        System.out.println("the document: valid = "
            + verify(client, publicKey, parameters, document, signed.signatureData()));
        System.out.println("another document: valid = " + verify(client, publicKey, parameters,
            "pay 900 to Ana".getBytes(StandardCharsets.UTF_8), signed.signatureData()));
    }

    static void withKeyPair(Client client) {
        // A key pair is two objects: the private key signs, the public key
        // verifies. Each gets its own usage mask; what both share goes in the
        // common attributes.
        CreateKeyPairResponse pair = client.createKeyPair(new CreateKeyPairRequest()
            .commonAttributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048))
            .privateKeyAttributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN))
            .publicKeyAttributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)));
        String privateKey = pair.privateKeyUniqueIdentifier().text();
        String publicKey = pair.publicKeyUniqueIdentifier().text();
        try {
            example(client, privateKey, publicKey);
        } finally {
            Common.retire(client, privateKey);
            Common.retire(client, publicKey);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(Sign::withKeyPair));
    }
}
