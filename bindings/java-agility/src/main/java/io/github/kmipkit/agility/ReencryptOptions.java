package io.github.kmipkit.agility;

import io.github.kmipkit.Item;

/**
 * The options of {@link Guard#reencrypt(io.github.kmipkit.Client, String,
 * String, Encrypted, ReencryptOptions)}.
 *
 * @param throughTheClient whether the plaintext may come to this program and
 *     go back, if the server cannot do without it
 * @param cryptographicParameters those of the new data; null for the key's
 *     own. For a mode with an IV, with <em>Random IV</em>
 */
public record ReencryptOptions(boolean throughTheClient, Item cryptographicParameters) {
    /** The plaintext does not leave the server, and the parameters are the key's own. */
    public ReencryptOptions() {
        this(false, null);
    }

    /**
     * The same, with {@code allowed} for {@link #throughTheClient()}.
     *
     * @param allowed whether the plaintext may come
     * @return the options
     */
    public ReencryptOptions throughTheClient(boolean allowed) {
        return new ReencryptOptions(allowed, cryptographicParameters);
    }

    /**
     * The same, with these {@link #cryptographicParameters()}.
     *
     * @param parameters the <em>Cryptographic Parameters</em>
     * @return the options
     */
    public ReencryptOptions cryptographicParameters(Item parameters) {
        return new ReencryptOptions(throughTheClient, parameters);
    }
}
