package io.github.kmipkit.agility;

import io.github.kmipkit.Item;
import java.util.Arrays;
import java.util.Objects;

/**
 * A signature, and what verifies it. The array is not copied.
 *
 * @param publicKey the identifier of the public key of the one that signed
 * @param signature the signature
 * @param cryptographicParameters those it was made with; null for the key's
 *     own. If they come with the data, trust them as little as
 *     {@code publicKey}: somebody else may choose a weak hash
 */
public record KeySignature(String publicKey, byte[] signature, Item cryptographicParameters) {
    /** Checks that there is a key and a signature. */
    public KeySignature {
        Objects.requireNonNull(publicKey, "publicKey");
        Objects.requireNonNull(signature, "signature");
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof KeySignature that && publicKey.equals(that.publicKey)
            && Arrays.equals(signature, that.signature)
            && Objects.equals(cryptographicParameters, that.cryptographicParameters);
    }

    @Override
    public int hashCode() {
        return 31 * publicKey.hashCode() + Arrays.hashCode(signature);
    }

    @Override
    public String toString() {
        return "KeySignature[" + publicKey + ", <" + signature.length + " bytes>]";
    }
}
