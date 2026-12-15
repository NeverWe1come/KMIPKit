package io.github.kmipkit.agility;

import io.github.kmipkit.Item;

/**
 * One of the two keys of a {@link Guard#signDual}: the one in use named
 * {@code name}.
 *
 * @param recipe a recipe that makes a pair
 * @param name the key's name
 * @param cryptographicParameters those to sign with; null for the key's own
 */
public record SignWith(String recipe, String name, Item cryptographicParameters) {
    /**
     * A key, with its own <em>Cryptographic Parameters</em>.
     *
     * @param recipe a recipe that makes a pair
     * @param name the key's name
     */
    public SignWith(String recipe, String name) {
        this(recipe, name, null);
    }
}
