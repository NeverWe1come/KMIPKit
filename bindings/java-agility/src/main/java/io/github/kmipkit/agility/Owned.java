package io.github.kmipkit.agility;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.function.Supplier;

/**
 * An object of the C library, freed by {@link #close()} or, if it is never
 * closed, when it is no longer reachable. Its methods may be called from any
 * thread. Closed while a call with it runs, it takes no new one, and is freed
 * when that one ends.
 */
abstract sealed class Owned implements AutoCloseable, Native.Handle
    permits Policy, SigningKey, TrustedKey, Guard, Source, Store, CentralServer {

    private static final Cleaner CLEANER = Cleaner.create();

    /** What is freed once: it must not refer to the owner, for the cleaner to run it. */
    private static final class Held implements Runnable {
        private final MethodHandle free;
        private final Runnable also;
        private final MemorySegment pointer;
        private int calls;
        private boolean closed;

        Held(MemorySegment pointer, MethodHandle free, Runnable also) {
            this.pointer = pointer;
            this.free = free;
            this.also = also;
        }

        /** Closes it without freeing it; false if it was closed. */
        synchronized boolean close() {
            boolean was = closed;
            closed = true;
            return !was;
        }

        /** A call begins; false if it is closed. */
        synchronized boolean hold() {
            if (!closed) {
                calls++;
            }
            return !closed;
        }

        /** A call ends: the last one frees what was closed meanwhile. */
        void release() {
            synchronized (this) {
                calls--;
                if (!closed || calls > 0) {
                    return;
                }
            }
            free();
        }

        /** Closes it, and frees it unless a call has it. */
        @Override
        public void run() {
            synchronized (this) {
                if (!close() || calls > 0) {
                    return;
                }
            }
            free();
        }

        private void free() {
            Native.run(free, pointer);
            also.run();
        }
    }

    private final Held held;
    private final Cleaner.Cleanable cleanable;

    Owned(MemorySegment pointer, MethodHandle free) {
        this(pointer, free, () -> { });
    }

    /** With {@code also} run once it is freed, closed or collected; it must not refer to this. */
    Owned(MemorySegment pointer, MethodHandle free, Runnable also) {
        this.held = new Held(pointer, free, also);
        this.cleanable = CLEANER.register(this, held);
    }

    private IllegalStateException closed() {
        return new IllegalStateException(getClass().getSimpleName() + " is closed");
    }

    /** Keeps it from being freed until {@link #release}; throws once it is closed. */
    final void hold() {
        if (!held.hold()) {
            throw closed();
        }
    }

    final void release() {
        held.release();
        // Until here the cleaner must not close what the call uses, nor the store of a guard.
        Reference.reachabilityFence(this);
    }

    /** What {@code body} gives, with this kept from being freed until it ends. */
    final <T> T holding(Supplier<T> body) {
        hold();
        try {
            return body.get();
        } finally {
            release();
        }
    }

    /**
     * The pointer, to be used only while this is held: {@link #hold} is what
     * fails once it is closed, and a call that has it goes on if it is closed
     * meanwhile.
     */
    @Override
    public MemorySegment pointer() {
        return held.pointer;
    }

    /** The pointer, which the caller now owns: closing this no longer frees it. */
    MemorySegment giveAway() {
        if (!held.close()) {
            throw closed();
        }
        cleanable.clean();
        return held.pointer;
    }

    /**
     * Frees it, or has the calls with it that run free it when they end.
     * Closing it again does nothing.
     */
    @Override
    public void close() {
        cleanable.clean();
    }
}
