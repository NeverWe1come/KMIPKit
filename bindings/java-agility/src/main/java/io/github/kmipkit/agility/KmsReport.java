package io.github.kmipkit.agility;

import io.github.kmipkit.KmipVersion;
import java.util.List;
import java.util.Map;

/**
 * What a KMS can do of what a policy asks ({@link Policy#check}).
 *
 * @param vendorIdentification <em>Vendor Identification</em>, as the server
 *     says it, or null
 * @param serverName <em>Server Name</em>, as the server says it, or null
 * @param productName <em>Product Name</em>, as the server says it, or null
 * @param serverVersion <em>Server Version</em>, as the server says it, or null
 * @param version the version of KMIP of the connection; null for one of a
 *     newer library that {@link KmipVersion} does not have
 * @param measured what the recipes were compared with; null if the product is
 *     not recognised, or was not verified over this version of KMIP
 * @param recipes each recipe of the policy, in its order
 */
public record KmsReport(String vendorIdentification, String serverName, String productName,
        String serverVersion, KmipVersion version, MeasuredOn measured, List<RecipeCheck> recipes) {

    /** The report the library's JSON says. */
    static KmsReport of(Map<?, ?> json) {
        KmipVersion version = null;
        for (KmipVersion known : KmipVersion.values()) {
            if (known.toString().equals(json.get("kmip"))) {
                version = known;
            }
        }
        MeasuredOn measured = json.get("measured") instanceof Map<?, ?> on
            ? new MeasuredOn((String) on.get("product"), (String) on.get("version")) : null;
        List<RecipeCheck> recipes = ((List<?>) json.get("recipes")).stream()
            .map(recipe -> (Map<?, ?>) recipe)
            .map(recipe -> new RecipeCheck((String) recipe.get("recipe"),
                Capability.of((String) recipe.get("can")), (String) recipe.get("why")))
            .toList();
        return new KmsReport((String) json.get("vendor"), (String) json.get("server"),
            (String) json.get("product"), (String) json.get("server_version"), version, measured, recipes);
    }
}
