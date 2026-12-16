package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Connections to one server shared by several threads ({@code kmip_pool} in C),
 * opened as they are needed.
 *
 * <pre>{@code
 * try (Pool pool = Pool.open(options, 4)) {
 *     // In each thread:
 *     try (Client client = pool.get()) {
 *         client.get(new GetRequest().uniqueIdentifier(id));
 *     }
 * }
 * }</pre>
 *
 * <p>A client of a pool is a client like any other; closing it gives it back.
 * What a pool does when a connection breaks, and what is sent again, is in
 * docs/connections.md. Closing the pool closes the clients it lent first.
 */
public final class Pool implements AutoCloseable {
    private final Handle handle;
    /** Taking a client shares the pool; closing it does not. */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    /** Set when the pool starts closing: no client is lent from then on. */
    private volatile boolean closing;
    /** The clients lent and not given back: weakly, so that a lost one is collected. */
    private final Set<Client> lent = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    private Pool(MemorySegment pointer, MemorySegment traceUser, MemorySegment hookUser) {
        this.handle = new Handle(this, pointer, freed -> {
            Native.kmip_pool_free(freed);
            for (MemorySegment user : new MemorySegment[] {traceUser, hookUser}) {
                if (!user.equals(MemorySegment.NULL)) {
                    Upcalls.unregister(user);
                }
            }
        }, null);
    }

    /**
     * A pool of at most {@code size} connections, opened as they are needed.
     *
     * @param options where and how to connect
     * @param size the most connections at once
     * @return the pool
     * @throws KmipException if the options cannot work
     * @throws IllegalArgumentException if {@code size} is negative
     */
    public static Pool open(ClientOptions options, int size) {
        Consumer<Event> trace = options.trace();
        RequestHook hook = options.requestHook();
        MemorySegment user = trace == null ? MemorySegment.NULL : Upcalls.register(trace);
        MemorySegment hookUser = hook == null ? MemorySegment.NULL : Upcalls.register(hook);
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_pool_new(options.write(marshal, user, hookUser),
                Marshal.size(size, "size"), out, error), error);
            return new Pool(out.get(ADDRESS, 0), user, hookUser);
        } catch (Throwable failure) {
            for (MemorySegment registered : new MemorySegment[] {user, hookUser}) {
                if (!registered.equals(MemorySegment.NULL)) {
                    Upcalls.unregister(registered);
                }
            }
            throw failure;
        }
    }

    private <T> T shared(Function<MemorySegment, T> body) {
        lock.readLock().lock();
        try {
            refuseClosing();
            return body.apply(handle.get("pool"));
        } finally {
            lock.readLock().unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Takes a connection, waiting for one if all are in use (as long as
     * {@link ClientOptions#poolWait} says).
     *
     * @return a client, to close to give it back
     * @throws KmipException if none could be had ({@link ErrorKind#POOL_TIMEOUT}),
     *     or connecting failed
     */
    public Client get() {
        return shared(pool -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_pool_get(pool, out, error), error);
                return lend(out.get(ADDRESS, 0));
            }
        });
    }

    /**
     * Takes a connection without waiting.
     *
     * @return a client, or nothing if every connection is in use
     * @throws KmipException if connecting failed
     */
    public Optional<Client> tryGet() {
        return shared(pool -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_pool_try_get(pool, out, error), error);
                MemorySegment client = out.get(ADDRESS, 0);
                return client.equals(MemorySegment.NULL) ? Optional.empty() : Optional.of(lend(client));
            }
        });
    }

    private void refuseClosing() {
        if (closing) {
            throw new IllegalStateException("the pool is closed");
        }
    }

    private Client lend(MemorySegment pointer) {
        Client client = Client.lent(pointer, this);
        lent.add(client);
        // Had by a call that waited when the pool began to close: given back,
        // for the next that waits.
        if (closing) {
            client.close();
            refuseClosing();
        }
        return client;
    }

    void returned(Client client) {
        lent.remove(client);
    }

    /**
     * How many connections the pool may have.
     *
     * @return the size
     */
    public int size() {
        return shared(pool -> (int) Native.kmip_pool_size(pool));
    }

    /**
     * How many connections are open and not in use.
     *
     * @return how many
     */
    public int idle() {
        return shared(pool -> (int) Native.kmip_pool_idle(pool));
    }

    /**
     * Closes the clients it lent (waiting for a call one of them is making),
     * then the pool. A {@link #get} that waits in another thread throws
     * {@link IllegalStateException}. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from a function the library
     *     calls (the pool's trace) while this thread takes a connection of the
     *     pool or makes a call with one: closing would free what that call uses
     */
    @Override
    public void close() {
        if (lock.getReadHoldCount() > 0) {
            throw new IllegalStateException("the pool is lending a connection on this thread: "
                + "its trace cannot close it");
        }
        synchronized (lent) {
            for (Client client : lent) {
                if (client.inCall()) {
                    throw new IllegalStateException("a client of the pool is in a call on this thread: "
                        + "a function the library calls cannot close the pool");
                }
            }
        }
        closing = true;
        List<Client> outstanding;
        synchronized (lent) {
            outstanding = new ArrayList<>(lent);
        }
        // Before the lock: a call that waits for one of them holds it.
        for (Client client : outstanding) {
            client.close();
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
        if (closing) {
            return "Pool[closed]";
        }
        try {
            return "Pool[size=" + size() + ", idle=" + idle() + "]";
        } catch (IllegalStateException closedMeanwhile) {
            return "Pool[closed]";
        }
    }
}
