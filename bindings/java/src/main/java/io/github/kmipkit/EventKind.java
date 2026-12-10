package io.github.kmipkit;

/** What a client tells its trace function. */
public enum EventKind {
    /** The client sent a request. */
    REQUEST(Abi.EVENT_REQUEST),

    /** The client received a response. */
    RESPONSE(Abi.EVENT_RESPONSE),

    /** The client connects again. */
    RECONNECTING(Abi.EVENT_RECONNECTING),

    /** The client sends a request again, or tries again to connect ({@link ClientOptions#connectRetry}). */
    RETRYING(Abi.EVENT_RETRYING),

    /** An operation failed. */
    FAILED(Abi.EVENT_FAILED),

    /**
     * An event of a newer library that this binding does not know yet: its
     * {@link Event#text()} says what happened. Never a number of the C ABI.
     */
    OTHER(-1);

    private final int number;

    EventKind(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_EVENT_*}).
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
    public static EventKind of(int number) {
        for (EventKind value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no EventKind is " + number);
    }
}
