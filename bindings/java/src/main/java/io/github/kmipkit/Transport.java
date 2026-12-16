package io.github.kmipkit;

/**
 * What carries the messages of a {@link Client#over client} instead of TLS:
 * a tunnel, another protocol, a test double ({@code kmip_transport} in C).
 *
 * <p>The library calls it on the thread of the client's caller, one exchange
 * at a time. A client cannot open its transport again: once an exchange
 * fails, the transport is closed and the client fails every later call with
 * {@link ErrorKind#CONNECTION}, without sending anything.
 */
public interface Transport {
    /**
     * Sends one request message, in TTLV, and returns the whole response
     * message, in TTLV.
     *
     * <p>{@code request} holds the whole message, key material included, and
     * is filled with zeros as soon as this returns or throws: copy what is to
     * be kept after it (and erasing that copy is then the program's). The
     * array returned is the program's; the binding erases its own copy of it.
     *
     * @param request the message, valid until this returns
     * @return the response; null is a failed exchange
     * @throws Exception if it could not be carried: the request fails with
     *     its message
     */
    byte[] exchange(byte[] request) throws Exception;

    /**
     * Called once: when an exchange has failed ({@link #exchange} threw, or
     * returned null), or else when the client is closed. An answer that
     * cannot be read keeps the transport. After a failed exchange the client sends nothing more through
     * this transport: its later calls fail with {@link ErrorKind#CONNECTION}.
     * By default nothing.
     */
    default void close() {}
}
