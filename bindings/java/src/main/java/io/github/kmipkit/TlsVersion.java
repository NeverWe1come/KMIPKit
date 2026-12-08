package io.github.kmipkit;

/** The oldest version of TLS a connection accepts. */
public enum TlsVersion {
    /** TLS 1.2 (the default). */
    TLS_1_2(Abi.TLS_1_2),

    /** TLS 1.3. */
    TLS_1_3(Abi.TLS_1_3);

    private final int number;

    TlsVersion(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TLS_*}).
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
    public static TlsVersion of(int number) {
        for (TlsVersion value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no TlsVersion is " + number);
    }
}
