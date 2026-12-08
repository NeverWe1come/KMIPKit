package io.github.kmipkit;

/**
 * What carries the messages of a {@link Client#over client} instead of TLS:
 * a tunnel, another protocol, a test double ({@code kmip_transport} in C).
 *
 * <p>The library calls it on the thread of the client's caller, one exchange
 * at a time.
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

    /** Called once, when the client is closed. By default nothing. */
    default void close() {}
}
