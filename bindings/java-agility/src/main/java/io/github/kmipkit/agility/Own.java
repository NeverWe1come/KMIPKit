package io.github.kmipkit.agility;

import java.util.function.Consumer;

/** What keeps a listener from changing itself, or closing its owner. */
final class Own {
    private Own() {
    }

    /** Fails on a thread that is in the listener {@code inside} marks. */
    static void refuseInside(ThreadLocal<Boolean> inside) {
        if (inside.get() != null) {
            throw new AgilityException(AgilityException.INVALID_ARGUMENT,
                "kmipkit-agility: a listener cannot change itself", 0, 0, "");
        }
    }

    /** Fails on a thread that is in the listener {@code inside} marks of the {@code owner} to close. */
    static void refuseClose(ThreadLocal<Boolean> inside, String owner) {
        if (inside.get() != null) {
            throw new IllegalStateException("the " + owner + " cannot be closed by its own listener");
        }
    }

    /** {@code listener}, with {@code inside} set on its thread while it runs. */
    static <T> Consumer<T> marking(ThreadLocal<Boolean> inside, Consumer<T> listener) {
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
