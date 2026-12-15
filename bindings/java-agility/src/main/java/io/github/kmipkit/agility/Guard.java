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
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Supplier;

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
        super(pointer, Native.GUARD_FREE, () -> {
            synchronized (listener) {
                LISTENERS.remove(listener.getAndSet(0));
            }
        });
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
                policy.pointer(), mode.number(), out, error), policy);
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
                pointer(), mode.number(), error), this);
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
                pointer(), tag.number(), error), this);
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
        // Taken at once: a store may change them between two calls.
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.GUARD_POLICIES.invokeExact(pointer(), out, error), this);
            MemorySegment stored = out.get(ADDRESS, 0);
            try {
                long count = (long) Native.get(Native.STORED_COUNT, stored);
                List<Policy> policies = new ArrayList<>();
                for (long index = 0; index < count; index++) {
                    policies.add(Policy.copy((MemorySegment) Native.get(Native.STORED_POLICY, stored, index)));
                }
                return List.copyOf(policies);
            } finally {
                Native.run(Native.STORED_FREE, stored);
            }
        }
    }

    /**
     * Calls {@code listener} with every finding from now on, on the thread
     * that sends the request, before it is sent; null stops it, and once
     * that returns, or once the guard is closed, the old listener is called
     * no more. It must be quick and must not block; what it throws is
     * ignored. It may use its guard (a request of its own is decided, and
     * its findings told, on the same thread), but not change its own
     * listener ({@link AgilityException#INVALID_ARGUMENT}) nor close it.
     *
     * @param listener the listener, or null
     */
    public void onFinding(Consumer<Finding> listener) {
        long number = listener == null ? 0 : NEXT.getAndIncrement();
        // One change at a time: the number the library has is the one kept.
        synchronized (this.listener) {
            if (listener != null) {
                LISTENERS.put(number, listener);
            }
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment function = listener == null ? MemorySegment.NULL : UPCALL;
                Native.check(arena, error -> (int) Native.GUARD_ON_FINDING.invokeExact(
                    pointer(), function, MemorySegment.ofAddress(number), error), this);
            } catch (RuntimeException | Error failed) {
                LISTENERS.remove(number);
                throw failed;
            }
            LISTENERS.remove(this.listener.getAndSet(number));
        }
    }

    /** The upcall: a finding for the listener {@code user}. */
    private static void found(MemorySegment user, MemorySegment pointer) {
        try {
            Consumer<Finding> listener = LISTENERS.get(user.address());
            if (listener == null) {
                return;
            }
            MemorySegment finding = pointer.reinterpret(Native.FINDING.byteSize());
            // Only the fields that fit in the library's structure are there.
            listener.accept(new Finding(
                text(finding, "policy"),
                text(finding, "rule"),
                Finding.Kind.of(Native.fits(finding, Native.FINDING, "kind")
                    ? finding.get(JAVA_INT, Native.offset(Native.FINDING, "kind")) : 0),
                Native.fits(finding, Native.FINDING, "operation")
                    ? finding.get(JAVA_INT, Native.offset(Native.FINDING, "operation")) : 0,
                text(finding, "message"),
                Native.fits(finding, Native.FINDING, "enforced")
                    && finding.get(JAVA_BOOLEAN, Native.offset(Native.FINDING, "enforced"))));
        } catch (Throwable ignored) {
            // An exception must not cross into the library.
        }
    }

    /** The text field {@code field} of a finding, or null if it does not fit. */
    private static String text(MemorySegment finding, String field) {
        return Native.fits(finding, Native.FINDING, field)
            ? Native.text(finding.get(ADDRESS, Native.offset(Native.FINDING, field))) : null;
    }

    /**
     * What the policies say of {@code message}: the request hook's answer.
     *
     * @param message the request message
     * @return to send it, refuse it, or send another in its place
     */
    public Verdict decide(Item message) {
        byte[] bytes = message.encode(Encoding.TTLV);
        // The request may carry key material: wiped however this ends.
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment decision = arena.allocate(Native.DECISION);
            decision.set(JAVA_LONG, 0, Native.DECISION.byteSize());
            MemorySegment data = arena.allocateFrom(JAVA_BYTE, bytes);
            try {
                Native.check(arena, error -> (int) Native.GUARD_DECIDE.invokeExact(
                    pointer(), data, (long) bytes.length, decision, error), this);
            } finally {
                data.fill((byte) 0);
            }
            try {
                return verdict(
                    decision.get(JAVA_INT, Native.offset(Native.DECISION, "verdict")),
                    Native.text(decision.get(ADDRESS, Native.offset(Native.DECISION, "reason"))),
                    () -> Native.bytes(
                        decision.get(ADDRESS, Native.offset(Native.DECISION, "message")),
                        decision.get(JAVA_LONG, Native.offset(Native.DECISION, "message_len"))));
            } finally {
                Native.run(Native.DECISION_FREE, decision);
            }
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** Whether a key request of {@code kind} is of a key (1), not of a pair (2); any other is refused. */
    static boolean isKey(int kind) {
        if (kind != 1 && kind != 2) {
            throw new AgilityException(AgilityException.INTERNAL,
                "kmipkit-agility: a kind of key request this package does not know (" + kind + ")", 0, 0, "");
        }
        return kind == 1;
    }

    /**
     * The verdict of the guard's: sent as written only when it says so (0),
     * filled (2) with {@code message}; any other is refused, one this
     * package does not know too.
     */
    static Verdict verdict(int verdict, String reason, Supplier<byte[]> message) {
        if (verdict == 0) {
            return Verdict.send();
        }
        if (verdict == 2) {
            byte[] filled = message.get();
            try {
                return Verdict.fill(Item.decode(Encoding.TTLV, filled));
            } finally {
                // The message to send may carry a key.
                Arrays.fill(filled, (byte) 0);
            }
        }
        return Verdict.refuse(reason != null
            ? reason : "kmipkit-agility: a verdict this package does not know (" + verdict + ")");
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
                if (isKey(made.get(JAVA_INT, Native.offset(Native.KEY_REQUEST, "kind")))) {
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
        return attributes(Item.decode(Encoding.TTLV, bytes).children());
    }

    static Attributes attributes(List<Item> items) {
        Attributes attributes = new Attributes();
        items.forEach(attributes::addItem);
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

    /**
     * The <em>Unique Identifier</em> of the <em>Active</em> key named
     * {@code name}; of a pair, the private key's, and {@code name} +
     * {@value #PUBLIC_SUFFIX} leads to the public one. It asks the server
     * each time, so it follows a rotation.
     *
     * @param client the client that sends each request, which its hook sees,
     *     as in the methods that follow
     * @param name the key's name
     * @return its identifier
     * @throws AgilityException {@link AgilityException#NOT_FOUND} or
     *     {@link AgilityException#SEVERAL} if it is not one key;
     *     {@link AgilityException#NOT_KNOWN} if the server did not look at the name
     */
    public String key(Client client, String name) {
        return Steps.run(this, client, Steps.KEY, null, name, null, 0).key();
    }

    /**
     * {@link #rotate(Client, String, String, Duration)} without an
     * <em>Offset</em>: the new key is <em>Active</em> at once.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @return what was done
     */
    public Rotated rotate(Client client, String recipe, String name) {
        return rotate(client, recipe, name, null);
    }

    /**
     * Gives the key named {@code name}, made as the recipe {@code recipe}
     * says, new material with <em>Re-key</em> (<em>Re-key Key Pair</em> for
     * a pair): a new key that has its name. The old one is left as the
     * server leaves it.
     *
     * <p>Look at {@link Rotated#problems()}: once the server made the new
     * key this does not fail, whatever the requests that follow throw (the
     * connection lost, the client closed, a hook that refuses). Before it,
     * it throws {@link AgilityException}, or what the request threw. If that
     * was the <em>Re-key</em>, and not a refusal, the server may have made
     * the key: ask {@link #key} before trying again.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset after how long the new key is <em>Active</em>, in whole
     *     seconds; null for at once
     * @return what was done
     * @throws AgilityException {@link AgilityException#NOT_FOUND},
     *     {@link AgilityException#SEVERAL}, {@link AgilityException#NOT_AS_RECIPE},
     *     {@link AgilityException#NOT_KNOWN} or {@link AgilityException#EXPIRED};
     *     {@link AgilityException#REFUSED} if no policy in force has the recipe
     */
    public Rotated rotate(Client client, String recipe, String name, Duration offset) {
        return Rotated.of(Steps.run(this, client, Steps.ROTATE, recipe, name, seconds(offset), 0).json());
    }

    /**
     * {@link #rotateIfDue(Client, String, String, Duration)} without an
     * <em>Offset</em>.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @return what was done, or null if the key is not due
     */
    public Rotated rotateIfDue(Client client, String recipe, String name) {
        return rotateIfDue(client, recipe, name, null);
    }

    /**
     * {@link #rotate(Client, String, String, Duration)} if the key is older
     * than the {@code rotate_every} of its recipe. Nothing calls it by
     * itself: call it from one program, or one scheduled task.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset as in {@link #rotate(Client, String, String, Duration)}
     * @return what was done; null if the key is not due, or its recipe has
     *     no {@code rotate_every}
     */
    public Rotated rotateIfDue(Client client, String recipe, String name, Duration offset) {
        Map<?, ?> json = Steps.run(this, client, Steps.ROTATE_IF_DUE, recipe, name, seconds(offset), 0).json();
        return json == null ? null : Rotated.of(json);
    }

    /** The seconds of an <em>Offset</em>, as the bits of an unsigned number; null for null. */
    private static Integer seconds(Duration offset) {
        if (offset == null) {
            return null;
        }
        if (offset.isNegative() || offset.toSeconds() >>> 32 != 0) {
            throw new IllegalArgumentException("offset is negative or too long: " + offset);
        }
        return (int) offset.toSeconds();
    }

    /**
     * {@link #inventory(Client, int)} with pages of 500 keys.
     *
     * @param client the client
     * @return the keys
     */
    public Inventory inventory(Client client) {
        return inventory(client, 0);
    }

    /**
     * The keys {@code client} sees, and of each, which policies it was made
     * under, whether the rules would allow it today and whether it is due to
     * rotate. It only reads: a <em>Locate</em> for each page, then a request
     * for each key. It fails only if the keys cannot be listed.
     *
     * @param client the client
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @return the keys
     */
    public Inventory inventory(Client client, int pageSize) {
        int size = (int) Native.count(pageSize, "pageSize");
        return Inventory.of(Steps.run(this, client, Steps.INVENTORY, null, null, null, size).json());
    }
}
