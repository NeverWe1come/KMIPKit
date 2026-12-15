package io.github.kmipkit.agility;

/**
 * A policy that the mark of a key names.
 *
 * @param name its name
 * @param version its version, 16 digits of its text's SHA-256
 * @param serial its serial, an unsigned number
 */
public record MarkedPolicy(String name, String version, long serial) {}
