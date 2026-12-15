package io.github.kmipkit.agility;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;
import java.util.concurrent.atomic.AtomicReference;

/**
 * An object of the C library, freed by {@link #close()} or, if it is never
 * closed, when it is no longer reachable.
 */
abstract sealed class Owned implements AutoCloseable, Native.Handle
    permits Policy, SigningKey, TrustedKey, Guard, Source, Store, CentralServer {

    private static final Cleaner CLEANER = Cleaner.create();

    /** The pointer, until it is freed or given away. */
    private final AtomicReference<MemorySegment> pointer;
    private final Cleaner.Cleanable cleanable;

    Owned(MemorySegment pointer, MethodHandle free) {
        this(pointer, free, () -> { });
    }

    /** With {@code also} run once it is freed, closed or collected; it must not refer to this. */
    Owned(MemorySegment pointer, MethodHandle free, Runnable also) {
        AtomicReference<MemorySegment> held = new AtomicReference<>(pointer);
        this.pointer = held;
        this.cleanable = CLEANER.register(this, () -> {
            MemorySegment left = held.getAndSet(null);
            if (left != null) {
                Native.run(free, left);
            }
            also.run();
        });
    }

    /** The pointer; throws once it is closed. */
    @Override
    public MemorySegment pointer() {
        MemorySegment held = pointer.get();
        if (held == null) {
            throw new IllegalStateException(getClass().getSimpleName() + " is closed");
        }
        return held;
    }

    /** The pointer, which the caller now owns: closing this no longer frees it. */
    MemorySegment giveAway() {
        MemorySegment held = pointer.getAndSet(null);
        if (held == null) {
            throw new IllegalStateException(getClass().getSimpleName() + " is closed");
        }
        cleanable.clean();
        return held;
    }

    /** Frees it. Closing it again does nothing. */
    @Override
    public void close() {
        cleanable.clean();
    }
}
