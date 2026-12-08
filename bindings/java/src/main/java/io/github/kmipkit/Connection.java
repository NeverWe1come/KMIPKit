package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A server connected to a {@link Listener} ({@code kmip_connection} in C).
 * One thread at a time uses it; the others wait.
 */
public final class Connection implements AutoCloseable {
    private final Handle handle;
    private final ReentrantLock lock = new ReentrantLock();

    Connection(MemorySegment pointer, Listener listener) {
        // The listener stays reachable while a connection it accepted lives.
        this.handle = new Handle(this, pointer, Native::kmip_connection_free, listener);
    }

    private <T> T with(java.util.function.Function<MemorySegment, T> body) {
        lock.lock();
        try {
            return body.apply(handle.get("connection"));
        } finally {
            lock.unlock();
        }
    }

    /**
     * The address of the server ({@code "192.0.2.1:40312"}).
     *
     * @return the address, or null if it cannot be known
     */
    public String peer() {
        return with(connection -> Read.ownedText(Native.kmip_connection_peer(connection)));
    }

    /**
     * The certificate the server presented, in DER, to tell servers apart.
     *
     * @return the certificate, or null if it gave none
     */
    public byte[] peerCertificate() {
        return with(connection -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment buffer = marshal.allocate(Structs.KMIP_BUFFER);
                Native.kmip_connection_peer_certificate(connection, buffer);
                try {
                    byte[] der = Read.bytes(buffer, 0);
                    return der == null || der.length == 0 ? null : der;
                } finally {
                    Native.kmip_buffer_free(buffer);
                }
            }
        });
    }

    /**
     * Answers what the server sends with {@code handler} until it closes the
     * connection or gives the roles back.
     *
     * @param handler what to answer
     * @return how it ended
     * @throws KmipException if it could not serve
     */
    public ServeEnd serve(Handler handler) {
        return with(connection -> handler.serve((structure, how, error) ->
            Native.kmip_connection_serve(connection, structure, how, error)));
    }

    /** Closes the connection. Closing twice does nothing. */
    @Override
    public void close() {
        lock.lock();
        try {
            handle.close();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public String toString() {
        return handle.isClosed() ? "Connection[closed]" : "Connection[" + peer() + "]";
    }
}
