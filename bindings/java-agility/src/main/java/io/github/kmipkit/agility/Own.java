package io.github.kmipkit.agility;

import java.util.function.Consumer;

/** What keeps a listener from changing itself. */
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
