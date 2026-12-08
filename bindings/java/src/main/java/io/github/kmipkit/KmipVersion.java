package io.github.kmipkit;

/** The versions of KMIP the library speaks. */
public enum KmipVersion {
    /** KMIP 2.0. */
    V2_0(Abi.VERSION_2_0),

    /** KMIP 2.1. */
    V2_1(Abi.VERSION_2_1),

    /** KMIP 3.0. */
    V3_0(Abi.VERSION_3_0);

    private final int number;

    KmipVersion(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_VERSION_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * The major version: 2 for KMIP 2.1.
     *
     * @return the major version
     */
    public int major() {
        return number >> 8;
    }

    /**
     * The minor version: 1 for KMIP 2.1.
     *
     * @return the minor version
     */
    public int minor() {
        return number & 0xFF;
    }

    /**
     * As it is written: {@code "2.1"}.
     *
     * @return the text
     */
    @Override
    public String toString() {
        return major() + "." + minor();
    }

    /**
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static KmipVersion of(int number) {
        for (KmipVersion value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no KmipVersion is " + number);
    }
}
