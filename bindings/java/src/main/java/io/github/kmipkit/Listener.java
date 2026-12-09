package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;

/**
 * Where servers connect to a client to send it KMIP's server-to-client
 * requests ({@code kmip_listener} in C): each server that connects is a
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
 * serve what it accepted. {@link #close()} waits until no thread is in
 * {@link #accept()}: an accept returns when a server connects and its
 * handshake ends (or fails), or when the
 * {@link ListenerOptions#acceptTimeout accept timeout} passes, and nothing
 * else interrupts one that waits. To stop a listener whose accepting thread
 * waits, give it an accept timeout and let that thread see it must stop
 * after a timeout; or connect to it once after asking that thread to stop;
 * or leave that thread as a daemon.
 */
public final class Listener implements AutoCloseable {
    private final Handle handle;
    /** Accepting (and asking the port) shares the listener; closing it does not. */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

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
        return shared(listener -> Short.toUnsignedInt(Native.kmip_listener_port(listener)));
    }

    private <T> T shared(Function<MemorySegment, T> body) {
        lock.readLock().lock();
        try {
            return body.apply(handle.get("listener"));
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Waits for a server to connect and does the TLS handshake with it.
     *
     * @return the connection, to close when done
     * @throws KmipException if the handshake fails; of kind
     *     {@link ErrorKind#TIMEOUT} if no server connected within the
     *     {@link ListenerOptions#acceptTimeout accept timeout}, after which
     *     the listener is still usable
     */
    public Connection accept() {
        return shared(listener -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_listener_accept(listener, out, error), error);
                return new Connection(out.get(ADDRESS, 0), this);
            }
        });
    }

    /**
     * Stops listening, once every {@link #accept()} in progress has returned
     * (it does not interrupt them: see the class). Closing twice does nothing.
     *
     * @throws IllegalStateException if this thread is in {@link #accept()}
     */
    @Override
    public void close() {
        if (lock.getReadHoldCount() > 0) {
            throw new IllegalStateException("this thread is accepting on the listener: it cannot close it");
        }
        lock.writeLock().lock();
        try {
            handle.close();
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public String toString() {
        return handle.isClosed() ? "Listener[closed]" : "Listener[port=" + port() + "]";
    }
}
