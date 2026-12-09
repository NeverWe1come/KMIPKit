package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.MemorySegment;

/**
 * What a client does, told to its trace function ({@link ClientOptions#trace}):
 * every request and response, as text for a person with the secrets masked,
 * and every reconnection, retry and failure (docs/diagnostics.md).
 *
 * @param kind what happened
 * @param text the event as text for a log: its first line says what happened;
 *     for a request or a response the message follows on the next lines, and
 *     for a failure its hint on a line of its own
 * @param message the message sent or received, as text for a person, secrets
 *     masked ({@link EventKind#REQUEST}, {@link EventKind#RESPONSE}); null otherwise
 * @param elapsedMicros how long the server took ({@link EventKind#RESPONSE})
 * @param host where it connects again ({@link EventKind#RECONNECTING}), or null
 * @param port where it connects again
 * @param attempt which attempt this is ({@link EventKind#RETRYING})
 * @param attempts how many attempts there may be
 * @param error the error ({@link EventKind#RETRYING}, {@link EventKind#FAILED}), or null
 * @param hint what may fix it ({@link EventKind#FAILED}), or null
 */
@SuppressWarnings("restricted")
public record Event(
        EventKind kind,
        String text,
        String message,
        long elapsedMicros,
        String host,
        int port,
        int attempt,
        int attempts,
        String error,
        String hint) {

    private static final long KIND = Layouts.offset(Structs.KMIP_EVENT, "kind");
    private static final long TEXT = Layouts.offset(Structs.KMIP_EVENT, "text");
    private static final long MESSAGE = Layouts.offset(Structs.KMIP_EVENT, "message");
    private static final long ELAPSED = Layouts.offset(Structs.KMIP_EVENT, "elapsed_us");
    private static final long HOST = Layouts.offset(Structs.KMIP_EVENT, "host");
    private static final long PORT = Layouts.offset(Structs.KMIP_EVENT, "port");
    private static final long ATTEMPT = Layouts.offset(Structs.KMIP_EVENT, "attempt");
    private static final long ATTEMPTS = Layouts.offset(Structs.KMIP_EVENT, "attempts");
    private static final long ERROR = Layouts.offset(Structs.KMIP_EVENT, "error");
    private static final long HINT = Layouts.offset(Structs.KMIP_EVENT, "hint");

    /** The kind; one this binding does not know is {@link EventKind#OTHER}, not lost. */
    static EventKind kind(int number) {
        for (EventKind kind : EventKind.values()) {
            if (kind.number() == number && kind != EventKind.OTHER) {
                return kind;
            }
        }
        return EventKind.OTHER;
    }

    static Event read(MemorySegment pointer) {
        MemorySegment event = pointer.reinterpret(Structs.KMIP_EVENT.byteSize());
        return new Event(
            kind(event.get(JAVA_INT, KIND)),
            CNames.translate(Read.cText(event.get(ADDRESS, TEXT))),
            Read.cText(event.get(ADDRESS, MESSAGE)),
            event.get(JAVA_LONG, ELAPSED),
            Read.cText(event.get(ADDRESS, HOST)),
            Short.toUnsignedInt(event.get(JAVA_SHORT, PORT)),
            event.get(JAVA_INT, ATTEMPT),
            event.get(JAVA_INT, ATTEMPTS),
            CNames.translate(Read.cText(event.get(ADDRESS, ERROR))),
            CNames.translate(Read.cText(event.get(ADDRESS, HINT))));
    }

    /** The event as text for a log: {@link #text()}. */
    @Override
    public String toString() {
        return text;
    }
}
