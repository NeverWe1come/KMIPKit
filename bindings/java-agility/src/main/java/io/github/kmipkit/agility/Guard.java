package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.Verdict;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Policies applied to every request of the clients it is the request hook
 * of ({@link #hook()}), and keys made by recipe ({@link #createKey}). Its
 * methods may be called from any thread, but {@link #close()} must not run
 * while another call on it does, nor while a client may still send through
 * it; closed, it refuses every request. A guard of a store keeps the store
 * alive, so that it keeps following it.
 *
 * <pre>{@code
 * try (Policy policy = Policy.fromFile(Path.of("payments.yaml"));
 *      Guard guard = Guard.of(policy, Mode.ENFORCE);
 *      Client client = Client.connect(options.requestHook(guard.hook()))) {
 *     Created key = guard.createKey(client, "payments-dek", "orders-2026");
 * }
 * }</pre>
 */
@SuppressWarnings("restricted")
public final class Guard extends Owned {
    /** The namespace of the mark in an <em>Application Specific Information</em>. */
    public static final String TAG_NAMESPACE = "kmipkit-agility";
    /** The vendor of the mark as a vendor attribute. */
    public static final String TAG_VENDOR = "kmipkit";
    /** The name of the mark as a vendor attribute. */
    public static final String TAG_ATTRIBUTE = "agility-policy";
    /** What the name of the public key of a pair ends with. */
    public static final String PUBLIC_SUFFIX = "-public";

    /** The listeners of the guards, by the number given to the library as {@code user}. */
    private static final Map<Long, Consumer<Finding>> LISTENERS = new ConcurrentHashMap<>();
    private static final AtomicLong NEXT = new AtomicLong(1);
    private static final MemorySegment UPCALL;

    static {
        try {
            UPCALL = Native.upcall(
                MethodHandles.lookup().findStatic(Guard.class, "found",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class)),
                FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /** The number of this guard's listener, or 0. */
    private final AtomicLong listener;
    /** The store it follows, kept alive while it is. */
    @SuppressWarnings("unused")
    private final Store store;

    Guard(MemorySegment pointer) {
        this(pointer, new AtomicLong(), null);
    }

    Guard(MemorySegment pointer, Store store) {
        this(pointer, new AtomicLong(), store);
    }

    // Collected without close(), it forgets its listener too.
    private Guard(MemorySegment pointer, AtomicLong listener, Store store) {
        super(pointer, Native.GUARD_FREE, () -> LISTENERS.remove(listener.getAndSet(0)));
        this.listener = listener;
        this.store = store;
    }

    /**
     * A guard with {@code policy} (copied: close yours when you like) in
     * {@code mode}.
     *
     * @param policy the policy
     * @param mode the mode
     * @return the guard
     */
    public static Guard of(Policy policy, Mode mode) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.GUARD_NEW.invokeExact(
                policy.pointer(), mode.ordinal(), out, error), policy);
            return new Guard(out.get(ADDRESS, 0));
        }
    }

    /**
     * Puts {@code policy} (copied) in force, alone, for the requests from now on.
     *
     * @param policy the policy
     */
    public void setPolicy(Policy policy) {
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.GUARD_SET_POLICY.invokeExact(
                pointer(), policy.pointer(), error), this, policy);
        }
    }

    /**
     * Changes the mode for the requests from now on.
     *
     * @param mode the mode
     */
    public void setMode(Mode mode) {
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.GUARD_SET_MODE.invokeExact(
                pointer(), mode.ordinal(), error), this);
        }
    }

    /**
     * The mode.
     *
     * @return the mode
     */
    public Mode mode() {
        try {
            return Mode.of((int) Native.get(Native.GUARD_MODE, pointer()));
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Changes where the guard writes which policies each object was made
     * under; {@link PolicyTag#APPLICATION_SPECIFIC_INFORMATION} by default.
     *
     * @param tag where
     */
    public void setTag(PolicyTag tag) {
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.GUARD_SET_TAG.invokeExact(
                pointer(), tag.ordinal(), error), this);
        }
    }

    /**
     * Where the guard writes the mark.
     *
     * @return where
     */
    public PolicyTag tag() {
        try {
            return PolicyTag.of((int) Native.get(Native.GUARD_TAG, pointer()));
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * The policies in force, by name.
     *
     * @return copies of them, for the caller to close
     */
    public List<Policy> policies() {
        long count = (long) Native.get(Native.GUARD_POLICY_COUNT, pointer());
        List<Policy> policies = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            for (long index = 0; index < count; index++) {
                MemorySegment out = arena.allocate(ADDRESS);
                long at = index;
                Native.check(arena, error -> (int) Native.GUARD_POLICY.invokeExact(
                    pointer(), at, out, error), this);
                policies.add(new Policy(out.get(ADDRESS, 0)));
            }
        }
        return List.copyOf(policies);
    }

    /**
     * Calls {@code listener} with every finding from now on, on the thread
     * that sends the request, before it is sent; null stops it. It must be
     * quick and must not block; what it throws is ignored.
     *
     * @param listener the listener, or null
     */
    public void onFinding(Consumer<Finding> listener) {
        long number = listener == null ? 0 : NEXT.getAndIncrement();
        if (listener != null) {
            LISTENERS.put(number, listener);
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment function = listener == null ? MemorySegment.NULL : UPCALL;
            Native.check(arena, error -> (int) Native.GUARD_ON_FINDING.invokeExact(
                pointer(), function, MemorySegment.ofAddress(number), error), this);
        } catch (RuntimeException failed) {
            LISTENERS.remove(number);
            throw failed;
        }
        LISTENERS.remove(this.listener.getAndSet(number));
    }

    /** The upcall: a finding for the listener {@code user}. */
    private static void found(MemorySegment user, MemorySegment pointer) {
        try {
            Consumer<Finding> listener = LISTENERS.get(user.address());
            if (listener == null) {
                return;
            }
            MemorySegment finding = pointer.reinterpret(Native.FINDING.byteSize());
            listener.accept(new Finding(
                Native.text(finding.get(ADDRESS, Native.offset(Native.FINDING, "policy"))),
                Native.text(finding.get(ADDRESS, Native.offset(Native.FINDING, "rule"))),
                Finding.Kind.of(finding.get(JAVA_INT, Native.offset(Native.FINDING, "kind"))),
                finding.get(JAVA_INT, Native.offset(Native.FINDING, "operation")),
                Native.text(finding.get(ADDRESS, Native.offset(Native.FINDING, "message"))),
                finding.get(JAVA_BOOLEAN, Native.offset(Native.FINDING, "enforced"))));
        } catch (Throwable ignored) {
            // An exception must not cross into the library.
        }
    }

    /**
     * What the policies say of {@code message}: the request hook's answer.
     *
     * @param message the request message
     * @return to send it, refuse it, or send another in its place
     */
    public Verdict decide(Item message) {
        byte[] bytes = message.encode(Encoding.TTLV);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment decision = arena.allocate(Native.DECISION);
            decision.set(JAVA_LONG, 0, Native.DECISION.byteSize());
            MemorySegment data = arena.allocateFrom(JAVA_BYTE, bytes);
            try {
                Native.check(arena, error -> (int) Native.GUARD_DECIDE.invokeExact(
                    pointer(), data, (long) bytes.length, decision, error), this);
            } finally {
                // The request may carry key material.
                data.fill((byte) 0);
                Arrays.fill(bytes, (byte) 0);
            }
            try {
                int verdict = decision.get(JAVA_INT, Native.offset(Native.DECISION, "verdict"));
                if (verdict == 1) {
                    return Verdict.refuse(Native.text(
                        decision.get(ADDRESS, Native.offset(Native.DECISION, "reason"))));
                }
                if (verdict == 2) {
                    return Verdict.fill(Item.decode(Encoding.TTLV, Native.bytes(
                        decision.get(ADDRESS, Native.offset(Native.DECISION, "message")),
                        decision.get(JAVA_LONG, Native.offset(Native.DECISION, "message_len")))));
                }
                return Verdict.send();
            } finally {
                Native.run(Native.DECISION_FREE, decision);
            }
        }
    }

    /**
     * The request hook of this guard, for {@code ClientOptions.requestHook}
     * or {@code Client.setRequestHook}. A message the guard cannot read is
     * refused, not sent: the policies are always followed. The guard must
     * not be closed while a client may still send through it.
     *
     * @return the hook
     */
    public RequestHook hook() {
        return this::decide;
    }

    /**
     * The request {@link #createKey} sends: the key the recipe {@code recipe}
     * says, named {@code name}, in the KMIP version {@code version}, with
     * the mark of the policies.
     *
     * @param recipe the recipe's name
     * @param name the key's name (of a pair, the private key's)
     * @param version the KMIP version of the client it is sent with
     * @return the request
     * @throws AgilityException {@link AgilityException#REFUSED} if no policy
     *     in force has the recipe, or its policy is deprecated
     */
    public KeyRequest keyRequest(String recipe, String name, KmipVersion version) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment made = arena.allocate(Native.KEY_REQUEST);
            made.set(JAVA_LONG, 0, Native.KEY_REQUEST.byteSize());
            Native.check(arena, error -> (int) Native.GUARD_KEY_REQUEST.invokeExact(
                pointer(), Native.c(arena, recipe), Native.c(arena, name), version.number(), made, error), this);
            try {
                Attributes attributes = attributes(made, "attributes");
                if (made.get(JAVA_INT, Native.offset(Native.KEY_REQUEST, "kind")) == 1) {
                    return new KeyRequest.Key(new CreateRequest()
                        .objectType(made.get(JAVA_INT, Native.offset(Native.KEY_REQUEST, "object_type")))
                        .attributes(attributes));
                }
                return new KeyRequest.Pair(new CreateKeyPairRequest()
                    .commonAttributes(attributes)
                    .privateKeyAttributes(attributes(made, "private_key_attributes"))
                    .publicKeyAttributes(attributes(made, "public_key_attributes")));
            } finally {
                Native.run(Native.KEY_REQUEST_FREE, made);
            }
        }
    }

    /** The list of attributes in the field {@code field} of a key request; null if empty. */
    private static Attributes attributes(MemorySegment made, String field) {
        byte[] bytes = Native.bytes(
            made.get(ADDRESS, Native.offset(Native.KEY_REQUEST, field)),
            made.get(JAVA_LONG, Native.offset(Native.KEY_REQUEST, field + "_len")));
        if (bytes.length == 0) {
            return null;
        }
        Attributes attributes = new Attributes();
        for (Item item : Item.decode(Encoding.TTLV, bytes).children()) {
            attributes.addItem(item);
        }
        return attributes;
    }

    /**
     * Makes the key the recipe {@code recipe} of a policy in force says,
     * named {@code name} (a pair: the private key {@code name}, the public
     * key {@code name} + {@value #PUBLIC_SUFFIX}).
     *
     * @param client the client to send it with; this guard should be its hook
     * @param recipe the recipe's name
     * @param name the key's name
     * @return what was made
     * @throws AgilityException {@link AgilityException#REFUSED} if no policy
     *     in force has the recipe, before anything is sent
     */
    public Created createKey(Client client, String recipe, String name) {
        KeyRequest request = keyRequest(recipe, name, client.version());
        if (request instanceof KeyRequest.Key key) {
            CreateResponse response = client.send(key.create());
            return new Created(response.uniqueIdentifier().text(), null);
        }
        CreateKeyPairResponse response = client.send(((KeyRequest.Pair) request).createKeyPair());
        return new Created(
            response.privateKeyUniqueIdentifier().text(), response.publicKeyUniqueIdentifier().text());
    }

}
