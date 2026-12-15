package io.github.kmipkit.agility;

/**
 * The key {@link Guard#createKey} or {@link Guard#rotate} made.
 *
 * @param uniqueIdentifier the <em>Unique Identifier</em> of the object made;
 *     of a pair, of the private key
 * @param publicKey of a pair, the public key's; null otherwise
 */
public record Created(String uniqueIdentifier, String publicKey) {}
