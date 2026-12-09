import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.util.List;

/**
 * The life of a key: create it, find it by name, put it in use, rotate it,
 * retire it and destroy it.
 *
 * <p>A key on a KMIP server has a <em>state</em>. It is created Pre-Active
 * (nobody can use it yet), becomes Active, and must be revoked (Deactivated
 * or Compromised) before it can be destroyed. The server enforces the order.
 */
public final class KeyLifecycle {
    private KeyLifecycle() {}

    static void printState(Client client, String key) {
        // Ask for the attributes wanted, by tag; without any, the server
        // returns all of them. An Attribute Reference is an item: an
        // Enumeration whose value is the tag of the attribute.
        List<Item> wanted = List.of(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE));
        Attributes read = client.getAttributes(new GetAttributesRequest()
            .uniqueIdentifier(key)
            .attributeReferences(wanted)).attributes();
        Item state = read.first(Tag.STATE);
        if (state != null) {
            System.out.println("state: " + Common.nameOf(Tag.STATE, state.enumerationValue()));
        }
    }

    static void example(Client client) {
        String name = Common.uniqueName("lifecycle");
        // The two keys of this example; null until the server has made them.
        String key = null;
        String rotated = null;
        try {
            // 1. Create. The server makes the key; it never has to leave it.
            //    The usage mask says what the key may do, and the server
            //    refuses the rest. The attributes of the key are a list, built
            //    one by one: the tag says which attribute, the method which
            //    type its value has.
            Attributes attributes = new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addName(name)
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
            key = client.create(new CreateRequest()
                    .objectType(ObjectType.SYMMETRIC_KEY)
                    .attributes(attributes))
                .uniqueIdentifier().text();
            System.out.println("created " + key);

            // 2. Find it again. A program usually keeps the name, not the
            //    identifier the server chose. Locate takes the attributes the
            //    objects wanted have.
            for (Id found : client.locate(new LocateRequest()
                    .attributes(new Attributes().addName(name))).uniqueIdentifiers()) {
                System.out.println("found by name: " + found.text());
            }

            // 3. Activate: from now on the key can be used.
            client.activate(new ActivateRequest().uniqueIdentifier(key));
            printState(client, key);

            // 4. Rotate: a new key with the same attributes replaces this one.
            //    The server links the two, so the old one can still decrypt
            //    old data.
            rotated = client.reKey(new ReKeyRequest().uniqueIdentifier(key)).uniqueIdentifier().text();
            System.out.println("rotated: " + key + " is replaced by " + rotated);

            // 5. Retire both. Revoking says why, and leaves the key in a state
            //    KMIP lets be destroyed (some servers destroy an active key
            //    too; revoking first works on all of them).
            for (String identifier : List.of(key, rotated)) {
                try {
                    client.revoke(new RevokeRequest()
                        .uniqueIdentifier(identifier)
                        .revocationReason(Common.revocationReason("the example is over")));
                } catch (KmipException notActive) {
                    // The replacement may not have been activated by the server.
                }
                client.destroy(new DestroyRequest().uniqueIdentifier(identifier));
                System.out.println("destroyed " + identifier);
            }
            key = null;
            rotated = null;
        } finally {
            // If something failed on the way, leave nothing behind all the same.
            Common.retire(client, key);
            Common.retire(client, rotated);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(KeyLifecycle::example));
    }
}
