package io.github.kmipkit.agility;

import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateRequest;

/**
 * The request that makes a key by recipe ({@link Guard#keyRequest}), with
 * the mark of the policies: to send another way than
 * {@link Guard#createKey}, in a batch or through a pool.
 */
public sealed interface KeyRequest permits KeyRequest.Key, KeyRequest.Pair {
    /**
     * A <em>Create</em>.
     *
     * @param create the request
     */
    record Key(CreateRequest create) implements KeyRequest {}

    /**
     * A <em>Create Key Pair</em>.
     *
     * @param createKeyPair the request
     */
    record Pair(CreateKeyPairRequest createKeyPair) implements KeyRequest {}
}
