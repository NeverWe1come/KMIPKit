package io.github.kmipkit.agility;

import java.io.Serializable;

/**
 * What {@link Guard#verifyDual} found of one signature.
 *
 * @param state what it is
 * @param why if it is denied or unknown, why, or ""; it may have text of a
 *     server: escape its control characters before a terminal sees it
 */
public record SignatureCheck(State state, String why) implements Serializable {
    /** What a signature is. Only {@link #VALID} is good. */
    public enum State {
        /** The server says it is valid. */
        VALID,
        /** The server says it is not. */
        INVALID,
        /** The policies refuse its key or its parameters; the server was not asked. */
        DENIED,
        /**
         * Not known: the server did not say, no policy is in force, a key of
         * the pair is <em>Compromised</em>; or an answer of a newer library
         * that this package does not know.
         */
        UNKNOWN;

        static State of(int number) {
            return switch (number) {
                case 1 -> VALID;
                case 2 -> INVALID;
                case 3 -> DENIED;
                default -> UNKNOWN;
            };
        }
    }

    static SignatureCheck of(int number, String why) {
        return new SignatureCheck(State.of(number), why == null ? "" : why);
    }
}
