import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.CertifyRequest;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Have the server issue an X.509 certificate for a key pair it holds, and
 * write it as PEM.
 *
 * <pre>
 * java ... Certificate.java
 * KMIP_VENDOR=cosmian java ... Certificate.java
 * </pre>
 *
 * <p>The first form is KMIP and nothing else. The second is for Cosmian KMS,
 * which reads the subject only from a structure of its own: it shows how a
 * vendor's extension is used ({@code io.github.kmipkit.vendors}) with the
 * same methods as everything else.
 */
public final class Certificate {
    private Certificate() {}

    static boolean forCosmian() {
        return "cosmian".equals(System.getenv("KMIP_VENDOR"));
    }

    /**
     * The subject as Cosmian KMS 5.30.0 reads it: every field of its
     * Certificate Attributes structure, the empty ones too. The tag of the
     * structure is the vendor's: {@code io.github.kmipkit.vendors} has it by
     * the name the vendor gives it.
     */
    static Item cosmianSubject(String commonName) {
        Map<Integer, String> fields = new LinkedHashMap<>();
        fields.put(Tag.CERTIFICATE_SUBJECT_CN, commonName);
        fields.put(Tag.CERTIFICATE_SUBJECT_O, "Example");
        fields.put(Tag.CERTIFICATE_SUBJECT_OU, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_EMAIL, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_C, "ES");
        fields.put(Tag.CERTIFICATE_SUBJECT_ST, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_L, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_UID, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_SERIAL_NUMBER, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_TITLE, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_DC, "");
        fields.put(Tag.CERTIFICATE_SUBJECT_DN_QUALIFIER, "");
        fields.put(Tag.CERTIFICATE_ISSUER_CN, "");
        fields.put(Tag.CERTIFICATE_ISSUER_O, "");
        fields.put(Tag.CERTIFICATE_ISSUER_OU, "");
        fields.put(Tag.CERTIFICATE_ISSUER_EMAIL, "");
        fields.put(Tag.CERTIFICATE_ISSUER_C, "");
        fields.put(Tag.CERTIFICATE_ISSUER_ST, "");
        fields.put(Tag.CERTIFICATE_ISSUER_L, "");
        fields.put(Tag.CERTIFICATE_ISSUER_UID, "");
        fields.put(Tag.CERTIFICATE_ISSUER_SERIAL_NUMBER, "");
        fields.put(Tag.CERTIFICATE_ISSUER_TITLE, "");
        fields.put(Tag.CERTIFICATE_ISSUER_DC, "");
        fields.put(Tag.CERTIFICATE_ISSUER_DN_QUALIFIER, "");
        List<Item> items = new ArrayList<>();
        fields.forEach((tag, value) -> items.add(Item.text(tag, value)));
        return Item.structure(Cosmian.TAG_CERTIFICATE_ATTRIBUTES, items);
    }

    /** Writes DER bytes as a PEM certificate. */
    static void printPem(byte[] der) {
        System.out.println("-----BEGIN CERTIFICATE-----");
        System.out.println(Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der));
        System.out.println("-----END CERTIFICATE-----");
    }

    /** Gives the identifier of what was issued. */
    static String example(Client client, String privateKey, String publicKey) {
        client.activate(new ActivateRequest().uniqueIdentifier(privateKey));
        client.activate(new ActivateRequest().uniqueIdentifier(publicKey));
        String commonName = Common.uniqueName("certificate");

        // Certify the public key. Without an issuer, the certificate is
        // signed with the private key of the same pair: self-signed.
        Attributes attributes;
        if (forCosmian()) {
            // A vendor's attribute goes in the list as the item it is.
            attributes = new Attributes().addItem(cosmianSubject(commonName));
        } else {
            // KMIP 2.x: the subject is one attribute per field.
            attributes = new Attributes()
                .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
                .addText(Tag.CERTIFICATE_SUBJECT_CN, commonName)
                .addText(Tag.CERTIFICATE_SUBJECT_O, "Example")
                .addText(Tag.CERTIFICATE_SUBJECT_C, "ES");
        }
        String certificate = client.certify(new CertifyRequest()
                .uniqueIdentifier(publicKey)
                .attributes(attributes))
            .uniqueIdentifier().text();
        System.out.println("issued certificate " + certificate);
        return certificate;
    }

    static void show(Client client, String certificate) {
        // A certificate is a managed object like a key: Get returns it, in DER.
        GetResponse got = client.get(new GetRequest().uniqueIdentifier(certificate));
        if (got.objectType() != ObjectType.CERTIFICATE) {
            throw new IllegalStateException(certificate + " is not a certificate");
        }
        Item value = got.object().child(Tag.CERTIFICATE_VALUE);
        printPem(value != null ? value.bytesValue() : new byte[0]);
    }

    static void withKeyPair(Client client) {
        CreateKeyPairResponse pair = client.createKeyPair(new CreateKeyPairRequest()
            .commonAttributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048))
            .privateKeyAttributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                    CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN))
            .publicKeyAttributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)));
        String privateKey = pair.privateKeyUniqueIdentifier().text();
        String publicKey = pair.publicKeyUniqueIdentifier().text();
        String certificate = null;
        try {
            certificate = example(client, privateKey, publicKey);
            show(client, certificate);
        } finally {
            Common.retire(client, certificate);
            Common.retire(client, privateKey);
            Common.retire(client, publicKey);
        }
    }

    public static void main(String[] arguments) {
        int code = Common.run(Certificate::withKeyPair);
        if (code != 0 && System.getenv("KMIP_VENDOR") == null) {
            System.err.println("note: Cosmian KMS reads the subject from a structure of its own: "
                + "set KMIP_VENDOR=cosmian");
        }
        System.exit(code);
    }
}
