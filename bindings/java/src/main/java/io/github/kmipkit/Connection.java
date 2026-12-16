package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A server connected to a {@link Listener} ({@code kmip_connection} in C).
 * One thread at a time uses it; the others wait. {@link #close()} from another
 * thread waits until {@link #serve} returns, that is until the server closes
 * the connection or gives the roles back (or the read times out): the C ABI
 * has no way to interrupt it. A handler's function cannot use or close the
 * connection it is called for ({@link IllegalStateException}).
 */
public final class Connection implements AutoCloseable {
    private final Handle handle;
    private final ReentrantLock lock = new ReentrantLock();

    Connection(MemorySegment pointer, Listener listener) {
        // The listener stays reachable while a connection it accepted lives.
        this.handle = new Handle(this, pointer, Native::kmip_connection_free, listener);
    }

    private <T> T with(java.util.function.Function<MemorySegment, T> body) {
        refuseReentry();
        lock.lock();
        try {
            return body.apply(handle.get("connection"));
        } finally {
            lock.unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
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
                MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
                Native.kmip_connection_peer_certificate(connection, buffer);
                try {
                    byte[] der = Read.buffer(buffer);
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

    private void refuseReentry() {
        if (lock.isHeldByCurrentThread()) {
            throw new IllegalStateException("the connection is serving on this thread: a handler's function "
                + "cannot use or close the connection it is called for");
        }
    }

    /**
     * Closes the connection, waiting for {@link #serve} in another thread to
     * return. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from a handler's function while
     *     this connection serves
     */
    @Override
    public void close() {
        refuseReentry();
        lock.lock();
        try {
            handle.close();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public String toString() {
        if (handle.isClosed()) {
            return "Connection[closed]";
        }
        try {
            return lock.isHeldByCurrentThread() ? "Connection[serving]" : "Connection[" + peer() + "]";
        } catch (IllegalStateException closedMeanwhile) {
            return "Connection[closed]";
        }
    }
}
