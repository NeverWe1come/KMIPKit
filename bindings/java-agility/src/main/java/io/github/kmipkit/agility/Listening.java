package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/** The listener of a guard or of a store. It must not refer to its owner, whose cleaner has it. */
final class Listening<T> {
    /** Every listener, by the number given to the library as {@code user}. */
    private static final Map<Long, Consumer<?>> ALL = new ConcurrentHashMap<>();
    private static final AtomicLong NEXT = new AtomicLong(1);

    /** Set on a thread while it is in the listener. */
    private final ThreadLocal<Boolean> inside = new ThreadLocal<>();
    /** The number of the listener, or 0. */
    private long number;

    /** The listener {@code user}, which the library was given with the upcall of a {@code T}; or null. */
    @SuppressWarnings("unchecked")
    static <T> Consumer<T> of(MemorySegment user) {
        return (Consumer<T>) ALL.get(user.address());
    }

    /**
     * Puts {@code listener}, or none if it is null, in place of the one there
     * is: {@code function} of the library gives {@code owner} the {@code upcall}.
     */
    void set(Owned owner, MethodHandle function, MemorySegment upcall, Consumer<T> listener) {
        // The library refuses it too, but the lock below may be of a thread
        // that waits there for this listener to end.
        if (inside.get() != null) {
            throw new AgilityException(AgilityException.INVALID_ARGUMENT,
                "kmipkit-agility: a listener cannot change itself", 0, 0, "");
        }
        long given = listener == null ? 0 : NEXT.getAndIncrement();
        // Held to the end: closed meanwhile, it forgets the listener after this.
        owner.holding(() -> {
            // One change at a time: the number the library has is the one kept.
            synchronized (this) {
                if (listener != null) {
                    ALL.put(given, marking(listener));
                }
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment called = listener == null ? MemorySegment.NULL : upcall;
                    Native.check(arena, error -> (int) function.invokeExact(
                        owner.pointer(), called, MemorySegment.ofAddress(given), error), owner);
                } catch (RuntimeException | Error failed) {
                    ALL.remove(given);
                    throw failed;
                }
                ALL.remove(number);
                number = given;
            }
            return null;
        });
    }

    /** The owner is freed: the library no longer calls it. */
    synchronized void forget() {
        ALL.remove(number);
        number = 0;
    }

    /** Fails on a thread that is in the listener of the {@code owner} to close. */
    void refuseClose(String owner) {
        if (inside.get() != null) {
            throw new IllegalStateException("the " + owner + " cannot be closed by its own listener");
        }
    }

    /** {@code listener}, with {@code inside} set on its thread while it runs. */
    private Consumer<T> marking(Consumer<T> listener) {
        return told -> {
            // It may be called from within itself.
            Boolean before = inside.get();
            inside.set(true);
            try {
                listener.accept(told);
            } finally {
                if (before == null) {
                    inside.remove();
                }
            }
        };
    }
}
