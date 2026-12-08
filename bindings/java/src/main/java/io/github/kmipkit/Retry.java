package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * When to send a request again after the connection failed
 * (docs/connections.md). Without one, a client sends again once the
 * operations that only read.
 *
 * @param attempts how many times more, at most; 0: never
 * @param delay how long to wait before the first
 * @param backoff by how much the wait is multiplied each time; 0: the default, 2
 * @param maxDelay the longest wait; null: the default, 30 s
 * @param also the operations ({@link io.github.kmipkit.spec.Operation}) to
 *     repeat besides the ones that only read
 */
public record Retry(int attempts, Duration delay, int backoff, Duration maxDelay, List<Integer> also) {
    private static final long ATTEMPTS = Layouts.offset(Structs.KMIP_RETRY, "attempts");
    private static final long DELAY = Layouts.offset(Structs.KMIP_RETRY, "delay_ms");
    private static final long BACKOFF = Layouts.offset(Structs.KMIP_RETRY, "backoff");
    private static final long MAX_DELAY = Layouts.offset(Structs.KMIP_RETRY, "max_delay_ms");
    private static final long ALSO = Layouts.offset(Structs.KMIP_RETRY, "also");

    /** Checks the values and copies the list. */
    public Retry {
        Objects.requireNonNull(delay, "delay");
        also = also == null ? List.of() : List.copyOf(also);
    }

    /**
     * Up to {@code attempts} more times, waiting {@code delay} before the first,
     * with the default backoff.
     *
     * @param attempts how many times more
     * @param delay the first wait
     * @return the retry
     */
    public static Retry of(int attempts, Duration delay) {
        return new Retry(attempts, delay, 0, null, List.of());
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.allocate(Structs.KMIP_RETRY);
        structure.set(JAVA_INT, ATTEMPTS, attempts);
        structure.set(JAVA_LONG, DELAY, delay.toMillis());
        structure.set(JAVA_INT, BACKOFF, backoff);
        structure.set(JAVA_LONG, MAX_DELAY, maxDelay == null ? 0 : maxDelay.toMillis());
        marshal.integers(structure, ALSO, also.isEmpty() ? null : also);
        return structure;
    }
}
