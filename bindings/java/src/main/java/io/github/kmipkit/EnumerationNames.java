package io.github.kmipkit;

/** How the values of enumerations are written in JSON and XML. */
public enum EnumerationNames {
    /** By name (the default). */
    BY_NAME(Abi.ENUMERATION_NAMES_BY_NAME),

    /** As numbers. */
    HEXADECIMAL(Abi.ENUMERATION_NAMES_HEXADECIMAL);

    private final int number;

    EnumerationNames(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_ENUMERATION_NAMES_*}).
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
    public static EnumerationNames of(int number) {
        for (EnumerationNames value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no EnumerationNames is " + number);
    }
}
