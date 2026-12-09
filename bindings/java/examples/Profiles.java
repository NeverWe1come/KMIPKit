import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Talk to two servers that need different things, with the same code.
 *
 * <p>Each server gets its own {@code ClientOptions}; one of them a server
 * profile, the settings the library keeps for a product at a version (masks
 * written as numbers, enumeration values in hexadecimal... for Cosmian KMS
 * 5.30.0). The code that uses them never asks which server it talks to. One
 * request then says something of its own, before what its connection says.
 *
 * <pre>
 * KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
 *     java ... examples/Profiles.java
 * </pre>
 *
 * <p>The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
 * that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
 * (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
 * JSON), with the profile KMIP_PROFILE names: the product and its version
 * (Cosmian KMS 5.30.0 if not set).
 */
public final class Profiles {
    private Profiles() {}

    public static void main(String[] arguments) {
        try {
            for (Map.Entry<String, ClientOptions> server : servers().entrySet()) {
                System.out.println(server.getKey() + ":");
                try (Client client = Client.connect(server.getValue())) {
                    use(client);
                }
            }
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }

    /** Each server, by what the program calls it, with its options. */
    static Map<String, ClientOptions> servers() {
        Map<String, ClientOptions> servers = new LinkedHashMap<>();
        servers.put("the standard", Common.options());

        String named = Common.variable("KMIP_PROFILE");
        named = named != null ? named : "Cosmian KMS 5.30.0";
        int space = named.lastIndexOf(' ');
        // A profile the library does not have, or a version it was not
        // prepared for, is an error here, before anything is sent: its message
        // names the versions the library knows.
        Profile profile = Profile.find(named.substring(0, Math.max(space, 0)), named.substring(space + 1));
        ClientOptions profiled = Common.options().profile(profile);
        String port = Common.variable("KMIP_PROFILE_PORT");
        if (port != null) {
            profiled.port(Common.port(port));
        }
        if (Common.variable("KMIP_PROFILE_HTTPS") != null) {
            profiled.https(true).encoding(Encoding.JSON);
        }
        servers.put(profile.toString(), profiled);
        return servers;
    }

    /** The same work, whatever the server: create a key, read it back, destroy it. */
    static void use(Client client) {
        int usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
        String key = Common.createAesKey(client, Common.uniqueName("profiles"), usage);
        try {
            // One request may say more than its connection: this one keeps
            // apart the attributes of the answer it cannot read, instead of
            // failing (UnreadableAttributes.KEEP), whatever the server's profile
            // says.
            GetResponse got = client.send(
                new GetRequest().uniqueIdentifier(key).keyFormatType(KeyFormatType.RAW),
                new Call().unreadableAttributes(UnreadableAttributes.KEEP));
            int length = got.object() != null ? client.keyBytes(got.object()).length : 0;
            System.out.println("  created a key of " + 8 * length + " bits and read it back");
        } finally {
            Common.retire(client, key);
        }
    }
}
