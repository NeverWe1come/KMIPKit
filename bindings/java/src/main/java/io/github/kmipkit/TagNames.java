package io.github.kmipkit;

/**
 * How the tags of KMIP are written in JSON and XML. A setting of a connection
 * ({@link ClientOptions}), a call ({@link Call}) or a batch ({@link Batch});
 * see docs/profiles.md.
 */
public enum TagNames {
    /**
     * By name ({@code "ActivationDate"}), as the examples and test cases of
     * KMIP do (the default).
     */
    BY_NAME(Abi.TAG_NAMES_BY_NAME),

    /**
     * As the number, in hexadecimal ({@code "0x420001"}; in XML, {@code <TTLV
     * tag="0x420001" ...>}): the other form the KMIP Profiles define.
     */
    HEXADECIMAL(Abi.TAG_NAMES_HEXADECIMAL);

    private final int number;

    TagNames(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TAG_NAMES_*}).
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
    public static TagNames of(int number) {
        for (TagNames value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no TagNames is " + number);
    }
}
