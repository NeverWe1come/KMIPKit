package io.github.kmipkit;

/** When a client connects. */
public enum ConnectionMode {
    /** One connection, kept open between requests (the default). */
    PERSISTENT(Abi.CONNECTION_PERSISTENT),

    /** A new connection for each request. */
    PER_REQUEST(Abi.CONNECTION_PER_REQUEST);

    private final int number;

    ConnectionMode(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_CONNECTION_*}).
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
    public static ConnectionMode of(int number) {
        for (ConnectionMode value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ConnectionMode is " + number);
    }
}
