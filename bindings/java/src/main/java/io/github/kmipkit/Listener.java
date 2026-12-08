package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;

/**
 * Where servers connect to a client (KMIP 3.0's server-to-client
 * messages, {@code kmip_listener} in C): each server that connects is a
 * {@link Connection} to {@link Connection#serve serve} with a {@link Handler}.
 *
 * <pre>{@code
 * try (Listener listener = Listener.bind(options)) {
 *     while (true) {
 *         try (Connection connection = listener.accept()) {
 *             connection.serve(handler);
 *         }
 *     }
 * }
 * }</pre>
 *
 * <p>It can be used by several threads at once: one accepting while others
 * serve what it accepted.
 */
public final class Listener implements AutoCloseable {
    private final Handle handle;

    private Listener(MemorySegment pointer) {
        this.handle = new Handle(this, pointer, Native::kmip_listener_free, null);
    }

    /**
     * Starts listening.
     *
     * @param options where and how
     * @return the listener
     * @throws KmipException if it cannot listen there
     */
    public static Listener bind(ListenerOptions options) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_listener_bind(options.write(marshal), out, error), error);
            return new Listener(out.get(ADDRESS, 0));
        }
    }

    /**
     * The port it listens at (useful when the address asked for port 0).
     *
     * @return the port, or 0 if it cannot be known
     */
    public int port() {
        return Short.toUnsignedInt(Native.kmip_listener_port(handle.get("listener")));
    }

    /**
     * Waits for a server to connect and does the TLS handshake with it.
     *
     * @return the connection, to close when done
     * @throws KmipException if the handshake fails
     */
    public Connection accept() {
        MemorySegment listener = handle.get("listener");
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_listener_accept(listener, out, error), error);
            return new Connection(out.get(ADDRESS, 0), this);
        }
    }

    /** Stops listening. Closing twice does nothing. */
    @Override
    public void close() {
        handle.close();
    }

    @Override
    public String toString() {
        return handle.isClosed() ? "Listener[closed]" : "Listener[port=" + port() + "]";
    }
}
