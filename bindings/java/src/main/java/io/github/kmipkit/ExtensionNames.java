package io.github.kmipkit;

/** How the items of a vendor are written in JSON and XML. */
public enum ExtensionNames {
    /** By name. */
    BY_NAME(Abi.EXTENSION_NAMES_BY_NAME),

    /** As numbers (the default: what the profiles say). */
    HEXADECIMAL(Abi.EXTENSION_NAMES_HEXADECIMAL);

    private final int number;

    ExtensionNames(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_EXTENSION_NAMES_*}).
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
    public static ExtensionNames of(int number) {
        for (ExtensionNames value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ExtensionNames is " + number);
    }
}
