package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.AddAttributeRequest;
import io.github.kmipkit.Client;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.ModifyAttributeRequest;
import io.github.kmipkit.ReKeyKeyPairRequest;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.Request;
import io.github.kmipkit.spec.Operation;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Keys by name, rotation and the inventory: the library says each request
 * and what the answers mean, and the program's client sends it
 * (decision 0039).
 */
final class Steps {
    static final int KEY = 1;
    static final int ROTATE = 2;
    static final int ROTATE_IF_DUE = 3;
    static final int INVENTORY = 4;

    private Steps() {}

    /**
     * What a task gave.
     *
     * @param key the identifier of the key, or null
     * @param json the rotation or the inventory, or null
     */
    record Done(String key, Map<?, ?> json) {}

    /**
     * Does a task with {@code client}. Whatever a request throws is told to
     * the library, which knows whether a new key was made: only then does it
     * not end the task, and otherwise it is thrown as it is.
     */
    static Done run(Guard guard, Client client, int kind, String recipe, String name, Integer offset, int pageSize) {
        return run(guard, client.version().number(), request -> client.sendRaw(request),
            kind, recipe, name, offset, pageSize);
    }

    /** The same, with {@code send} for a client of KMIP {@code version}. */
    static Done run(Guard guard, int version, Function<Request<?>, Item> send, int kind, String recipe, String name,
            Integer offset, int pageSize) {
        MemorySegment steps;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment task = arena.allocate(Native.TASK);
            task.set(JAVA_LONG, 0, Native.TASK.byteSize());
            task.set(JAVA_INT, Native.offset(Native.TASK, "kind"), kind);
            task.set(JAVA_INT, Native.offset(Native.TASK, "page_size"), pageSize);
            task.set(ADDRESS, Native.offset(Native.TASK, "recipe"), Native.c(arena, recipe));
            task.set(ADDRESS, Native.offset(Native.TASK, "name"), Native.c(arena, name));
            task.set(ADDRESS, Native.offset(Native.TASK, "offset"),
                offset == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_INT, offset));
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.GUARD_START.invokeExact(
                guard.pointer(), task, version, out, error), guard);
            steps = out.get(ADDRESS, 0);
        }
        try {
            byte[] payload = null;
            Throwable failure = null;
            Error stopped = null;
            while (true) {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment step;
                    try {
                        step = next(arena, steps, payload, failure);
                    } catch (AgilityException ended) {
                        // The library may take the failure for less than it is.
                        if (stopped != null) {
                            throw stopped;
                        }
                        throw ended;
                    }
                    try {
                        if (step.get(JAVA_INT, Native.offset(Native.STEP, "operation")) == 0) {
                            String json = text(step, "json");
                            return new Done(text(step, "unique_identifier"),
                                json == null ? null : (Map<?, ?>) Json.read(json));
                        }
                        payload = null;
                        failure = null;
                        try {
                            payload = send.apply(request(step)).encode(Encoding.TTLV);
                        } catch (RuntimeException why) {
                            failure = why;
                        } catch (Error why) {
                            if (kind == KEY || kind == INVENTORY) {
                                throw why;
                            }
                            failure = why;
                            stopped = why;
                        }
                    } finally {
                        Native.run(Native.STEP_FREE, step);
                    }
                }
            }
        } finally {
            Native.run(Native.STEPS_FREE, steps);
            // Until the end, for its listener to be told every finding.
            Reference.reachabilityFence(guard);
        }
    }

    /** The next request, or the end; {@code failure} itself is thrown if the task ends with it. */
    private static MemorySegment next(Arena arena, MemorySegment steps, byte[] payload, Throwable failure) {
        MemorySegment step = arena.allocate(Native.STEP);
        step.set(JAVA_LONG, 0, Native.STEP.byteSize());
        MemorySegment answer = payload == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, payload);
        MemorySegment told = MemorySegment.NULL;
        if (failure != null) {
            String why = failure.getMessage() != null ? failure.getMessage() : failure.toString();
            told = Native.c(arena, why.replace("\0", ""));
        }
        MemorySegment message = told;
        boolean lost = failure instanceof KmipException kmip && kmip.isConnectionFailure();
        try {
            Native.check(arena, error -> (int) Native.STEPS_NEXT.invokeExact(
                steps, answer, answer.byteSize(), message, lost, step, error));
        } catch (AgilityException ended) {
            if (ended.status() == AgilityException.SENDING) {
                if (failure instanceof Error serious) {
                    throw serious;
                }
                throw (RuntimeException) failure;
            }
            throw ended;
        }
        return step;
    }

    private static String text(MemorySegment step, String field) {
        return Native.text(step.get(ADDRESS, Native.offset(Native.STEP, field)));
    }

    /** The request of {@code step}, typed. */
    static Request<?> request(MemorySegment step) {
        int operation = step.get(JAVA_INT, Native.offset(Native.STEP, "operation"));
        String key = text(step, "unique_identifier");
        Integer offset = step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "has_offset"))
            ? step.get(JAVA_INT, Native.offset(Native.STEP, "offset")) : null;
        List<Item> items = Item.decode(Encoding.TTLV, Native.bytes(
            step.get(ADDRESS, Native.offset(Native.STEP, "items")),
            step.get(JAVA_LONG, Native.offset(Native.STEP, "items_len")))).children();
        return switch (operation) {
            case Operation.LOCATE -> {
                int past = step.get(JAVA_INT, Native.offset(Native.STEP, "offset_items"));
                yield new LocateRequest()
                    .maximumItems(step.get(JAVA_INT, Native.offset(Native.STEP, "maximum_items")))
                    .offsetItems(past == 0 ? null : past)
                    .attributes(Guard.attributes(items));
            }
            case Operation.GET_ATTRIBUTES ->
                new GetAttributesRequest().uniqueIdentifier(key).attributeReferences(items);
            case Operation.ACTIVATE -> new ActivateRequest().uniqueIdentifier(key);
            case Operation.RE_KEY -> new ReKeyRequest().uniqueIdentifier(key).offset(offset);
            case Operation.RE_KEY_KEY_PAIR ->
                new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(key).offset(offset);
            case Operation.ADD_ATTRIBUTE ->
                new AddAttributeRequest().uniqueIdentifier(key).newAttribute(items.get(0));
            case Operation.MODIFY_ATTRIBUTE -> new ModifyAttributeRequest()
                .uniqueIdentifier(key).newAttribute(items.get(0)).currentAttribute(items.get(1));
            default -> throw new AgilityException(AgilityException.INTERNAL,
                "kmipkit-agility: a request this package does not know (" + operation + ")", 0, 0, "");
        };
    }
}
