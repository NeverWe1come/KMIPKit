package io.github.kmipkit.agility;

/**
 * What a rule of a policy did or found in a request.
 *
 * @param policy the policy's {@code name}
 * @param rule the rule's {@code rule}; "" for {@link Kind#UNAVAILABLE} and {@link Kind#NOT_MARKED}
 * @param kind what it is
 * @param operation the operation (an {@code Operation} of the core), or 0
 * @param message what it found, in words: {@code Cryptographic Algorithm DES is denied}
 * @param enforced whether it was applied: false in {@link Mode#WARN} for a
 *     refusal or a field filled in, which were only reported
 */
public record Finding(String policy, String rule, Kind kind, int operation, String message, boolean enforced) {
    /** What a finding is. */
    public enum Kind {
        /** The request was refused, or would have been. */
        REFUSED,
        /** A rule of {@code effect: warn} matched. */
        WARNED,
        /** A field was filled in, or would have been. */
        FILLED,
        /** The policy could not be had, and the store refuses. */
        UNAVAILABLE,
        /**
         * The object was sent unmarked: the program wrote the attribute the
         * mark goes in ({@link Guard#setTag}) itself. The rule is "".
         */
        NOT_MARKED,
        /**
         * A kind of a newer library that this package does not know yet:
         * the message says what happened. Never a number of the C ABI.
         */
        OTHER;

        static Kind of(int number) {
            return number >= 1 && number <= NOT_MARKED.ordinal() + 1 ? values()[number - 1] : OTHER;
        }
    }
}
