package io.github.kmipkit;

/**
 * An object the {@link Probe} made, and what remains of it.
 *
 * @param uniqueIdentifier its Unique Identifier
 * @param name its name, {@code kmipkit-probe-<run>-<n>}
 * @param kind what it is, in a few words
 * @param destroyed what the server answered to <em>Destroy</em>
 * @param remains what remains of it: only {@link ProbeRemains#LEFT} may still
 *     be usable
 * @param remainsText the same in words, with what the server said
 */
public record ProbeObject(String uniqueIdentifier, String name, String kind, String destroyed,
                          ProbeRemains remains, String remainsText) {}
