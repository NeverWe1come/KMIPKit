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
     * @param request the message
     * @return the response
     * @throws Exception if it could not be carried: the request fails with
     *     its message
     */
    byte[] exchange(byte[] request) throws Exception;

    /**
     * Called once: when an exchange has failed (what {@link #exchange}
     * threw, or an answer that is not KMIP), or else when the client is
     * closed. After a failed exchange the client sends nothing more through
     * this transport: its later calls fail with {@link ErrorKind#CONNECTION}.
     * By default nothing.
     */
    default void close() {}
}
