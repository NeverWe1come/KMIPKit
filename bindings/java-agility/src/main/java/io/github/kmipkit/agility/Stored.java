package io.github.kmipkit.agility;

/**
 * A policy a {@link Store} holds.
 *
 * @param policy the policy, a copy for the caller to close
 * @param fingerprint its fingerprint, as its source gives it
 */
public record Stored(Policy policy, String fingerprint) {}
