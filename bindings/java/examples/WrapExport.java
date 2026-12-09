import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.EncodingOption;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.WrappingMethod;

/**
 * Take a key out of the server safely: wrapped (encrypted) with another key,
 * so that it never travels or rests in the clear.
 *
 * <p>The usual reason is moving a key to another system that holds the same
 * wrapping key, or keeping a backup that is useless without the server.
 */
public final class WrapExport {
    private WrapExport() {}

    /**
     * How to wrap: encrypt the key bytes with the wrapping key, using AES Key
     * Wrap (RFC 3394), the algorithm made for this. Key Wrapping
     * Specification is a structure built as an item, with two more inside.
     */
    static Item specification(Client client, String wrappingKey) {
        Item parameters = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.NISTKEYWRAP)
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .item();
        // Inside an item, an identifier has the type the version of KMIP of
        // the connection gives it; the client chooses it.
        Item identifier = client.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, wrappingKey);
        return Item.structure(Tag.KEY_WRAPPING_SPECIFICATION,
            Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
            Item.structure(Tag.ENCRYPTION_KEY_INFORMATION, identifier, parameters),
            // Wrap the key bytes alone, not a TTLV structure around them: what
            // any other implementation of RFC 3394 unwraps.
            Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING));
    }

    static void example(Client client, String wrappingKey, String dataKey) {
        client.activate(new ActivateRequest().uniqueIdentifier(wrappingKey));
        client.activate(new ActivateRequest().uniqueIdentifier(dataKey));

        Item wrapped = client.get(new GetRequest()
            .uniqueIdentifier(dataKey)
            .keyWrappingSpecification(specification(client, wrappingKey))).object();
        // The object is an item: a Symmetric Key, with a Key Block inside. The
        // Key Value of a wrapped key is a Byte String; of one in the clear, a
        // structure with the Key Material in it.
        Item block = wrapped.child(Tag.KEY_BLOCK);
        Item value = block != null ? block.child(Tag.KEY_VALUE) : null;
        if (value == null || value.type() != ItemType.BYTE_STRING) {
            throw new IllegalStateException("the server returned the key unwrapped");
        }
        // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
        System.out.println("the key, wrapped: " + value.bytesValue().length + " bytes");

        // The key block says how it was wrapped, for whoever unwraps it.
        Item how = block.child(Tag.KEY_WRAPPING_DATA);
        Item method = how != null ? how.child(Tag.WRAPPING_METHOD) : null;
        if (method == null) {
            throw new IllegalStateException("the wrapped key does not say how it was wrapped");
        }
        System.out.println("wrapping method: " + Common.nameOf(Tag.WRAPPING_METHOD, method.enumerationValue()));

        // For comparison, the same key in the clear. A server lets a key out
        // like this only if it is extractable and not sensitive; many keys
        // should be neither.
        Item plain = client.get(new GetRequest().uniqueIdentifier(dataKey)).object();
        // The bytes of the key, whatever the format the server sent it in.
        byte[] key = client.keyBytes(plain);
        System.out.println("the key, in the clear: " + key.length + " bytes");
    }

    static void withKeys(Client client) {
        String wrappingKey = null;
        String dataKey = null;
        try {
            // The wrapping key: it may wrap and unwrap other keys, nothing else.
            wrappingKey = Common.createAesKey(client, Common.uniqueName("wrapping"),
                CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY);
            // The key to take out.
            dataKey = Common.createAesKey(client, Common.uniqueName("data"),
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
            example(client, wrappingKey, dataKey);
        } finally {
            Common.retire(client, dataKey);
            Common.retire(client, wrappingKey);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(WrapExport::withKeys));
    }
}
