package io.github.kmipkit.agility;

import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Item;
import java.util.Arrays;
import java.util.Objects;

/**
 * Data a key encrypted, and all that <em>Decrypt</em> needs: what a program
 * keeps, whole. A field the data does not have is null. The arrays are not
 * copied.
 *
 * @param uniqueIdentifier the identifier of the key, and not its name, which
 *     will lead to another
 * @param data the ciphertext
 * @param ivCounterNonce its <em>IV/Counter/Nonce</em>
 * @param authenticatedEncryptionTag its <em>Authenticated Encryption Tag</em>
 * @param authenticatedEncryptionAdditionalData what was authenticated with it
 * @param cryptographicParameters those it was encrypted with; null for the
 *     key's own
 */
public record Encrypted(String uniqueIdentifier, byte[] data, byte[] ivCounterNonce,
        byte[] authenticatedEncryptionTag, byte[] authenticatedEncryptionAdditionalData,
        Item cryptographicParameters) {
    /** Checks that there is data, and a key. */
    public Encrypted {
        Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier");
        Objects.requireNonNull(data, "data");
    }

    /**
     * What <em>Encrypt</em> answered, with what an answer does not have.
     *
     * @param answer the answer, which has to name the key with the identifier
     *     the server assigned: a <em>Name</em> or a <em>Reference</em> of KMIP
     *     3.0 is as none
     * @param additionalData the <em>Authenticated Encryption Additional
     *     Data</em> of the request, or null
     * @param cryptographicParameters those of the request, or null
     * @return the data, to keep
     */
    public static Encrypted of(EncryptResponse answer, byte[] additionalData, Item cryptographicParameters) {
        return new Encrypted(
            Objects.requireNonNull(Guard.assigned(answer.uniqueIdentifier()), "the answer does not name the key"),
            answer.data(), answer.ivCounterNonce(), answer.authenticatedEncryptionTag(), additionalData,
            cryptographicParameters);
    }

    private Object[] fields() {
        return new Object[] {uniqueIdentifier, data, ivCounterNonce, authenticatedEncryptionTag,
            authenticatedEncryptionAdditionalData, cryptographicParameters};
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Encrypted that && Arrays.deepEquals(fields(), that.fields());
    }

    @Override
    public int hashCode() {
        return Arrays.deepHashCode(fields());
    }

    /** The key, and how many bytes: never the bytes. */
    @Override
    public String toString() {
        return "Encrypted[" + uniqueIdentifier + ", <" + data.length + " bytes>]";
    }
}
