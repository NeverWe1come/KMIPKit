package io.github.kmipkit;

/**
 * What the agreement on the KMIP version (<em>Discover Versions</em>, asked in
 * the newest version first) makes of an answer it cannot read. A setting of
 * the connection only. A setting of a connection ({@link ClientOptions}); see
 * docs/profiles.md.
 */
public enum Negotiation {
    /**
     * It counts as a refusal of the version the question was asked in, and the
     * next version is tried (the default). A server that speaks KMIP refuses a
     * version it does not have, which is read the same.
     */
    UNREADABLE_IS_REFUSAL(Abi.NEGOTIATION_UNREADABLE_IS_REFUSAL),

    /**
     * Only a refusal does: an answer that cannot be read ends the agreement
     * with its error.
     */
    ONLY_REFUSALS(Abi.NEGOTIATION_ONLY_REFUSALS);

    private final int number;

    Negotiation(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_NEGOTIATION_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static Negotiation of(int number) {
        for (Negotiation value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no Negotiation is " + number);
    }
}
