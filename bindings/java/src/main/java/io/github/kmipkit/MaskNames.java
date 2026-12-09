package io.github.kmipkit;

/**
 * How a mask (<em>Cryptographic Usage Mask</em>, <em>Storage Status
 * Mask</em>...) is written in JSON and XML. Reading accepts both. A setting of
 * a connection ({@link ClientOptions}), a call ({@link Call}) or a batch
 * ({@link Batch}); see docs/profiles.md.
 */
public enum MaskNames {
    /**
     * By the names of its bits ({@code "Encrypt|Decrypt"} in JSON, {@code
     * "Encrypt Decrypt"} in XML), as every mask of KMIP's test cases is (the
     * default).
     */
    BY_NAME(Abi.MASK_NAMES_BY_NAME),

    /**
     * As the Integer it is ({@code 12}): the other form the KMIP Profiles
     * define, for a server that does not read the names.
     */
    NUMBER(Abi.MASK_NAMES_NUMBER);

    private final int number;

    MaskNames(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_MASK_NAMES_*}).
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
    public static MaskNames of(int number) {
        for (MaskNames value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no MaskNames is " + number);
    }
}
