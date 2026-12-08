package io.github.kmipkit;

/** How serving what a server sends ended. */
public enum ServeEnd {
    /** The server closed the connection. */
    CLOSED(Abi.SERVE_END_CLOSED),

    /** The server gave the roles back: the connection is the client's again. */
    ROLES_RESTORED(Abi.SERVE_END_ROLES_RESTORED);

    private final int number;

    ServeEnd(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_SERVE_END_*}).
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
    public static ServeEnd of(int number) {
        for (ServeEnd value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ServeEnd is " + number);
    }
}
