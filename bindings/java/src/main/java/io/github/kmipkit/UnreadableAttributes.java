package io.github.kmipkit;

/** What a client does with an attribute of a response it cannot read. */
public enum UnreadableAttributes {
    /** The response is an error (the default). */
    FAIL(Abi.UNREADABLE_ATTRIBUTES_FAIL),

    /** Such attributes are set apart in {@code unreadAttributes} and the rest is read. */
    KEEP(Abi.UNREADABLE_ATTRIBUTES_KEEP);

    private final int number;

    UnreadableAttributes(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_UNREADABLE_ATTRIBUTES_*}).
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
    public static UnreadableAttributes of(int number) {
        for (UnreadableAttributes value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no UnreadableAttributes is " + number);
    }
}
