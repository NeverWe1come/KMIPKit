package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * What a request is sent with besides its own fields ({@code kmip_call} in C):
 * whether the server may perform it asynchronously, fields of a vendor after
 * those of KMIP, and whether the values of enumerations are checked.
 *
 * <pre>{@code
 * Call call = new Call().asynchronous(AsynchronousIndicator.OPTIONAL);
 * try {
 *     client.send(request, call);
 * } catch (KmipException e) {
 *     if (e.kind() == ErrorKind.PENDING) {
 *         byte[] correlation = e.correlationValue(); // to give to Poll
 *     }
 * }
 * }</pre>
 */
public final class Call {
    private static final long SIZE = Layouts.offset(Structs.KMIP_CALL, "size");
    private static final long ASYNCHRONOUS = Layouts.offset(Structs.KMIP_CALL, "asynchronous");
    private static final long EXTENSIONS = Layouts.offset(Structs.KMIP_CALL, "extensions");
    private static final long VALUES_AS_GIVEN = Layouts.offset(Structs.KMIP_CALL, "values_as_given");

    private int asynchronous;
    private final List<Item> extensions = new ArrayList<>();
    private boolean valuesAsGiven;

    /** Nothing more than the request. */
    public Call() {}

    /**
     * Whether the server may perform the request asynchronously
     * ({@link io.github.kmipkit.spec.AsynchronousIndicator}): Optional lets it,
     * Mandatory requires it, Prohibited forbids it. 0 (the default): nothing
     * is said, which a server takes as Prohibited. A server that takes the
     * request without performing it yet answers {@link ErrorKind#PENDING}.
     *
     * @param indicator the value
     * @return this call
     */
    public Call asynchronous(int indicator) {
        this.asynchronous = indicator;
        return this;
    }

    /**
     * A field of a vendor to send after those of the request: an item built
     * from a tag of the vendor. For a vendor's <em>attribute</em>,
     * {@link Attributes#addItem(Item)} instead.
     *
     * @param extension the field
     * @return this call
     */
    public Call extension(Item extension) {
        extensions.add(Objects.requireNonNull(extension, "extension"));
        return this;
    }

    /**
     * Sends the values of enumerations as the numbers given, without
     * checking that the version of KMIP in use defines them: a value of KMIP
     * 3.0 in a message of 2.1, wherever it is in the request. Everything else
     * is checked as always. For what a server accepts and KMIP does not say,
     * and for testing servers.
     *
     * @param asGiven true to send them unchecked
     * @return this call
     */
    public Call valuesAsGiven(boolean asGiven) {
        this.valuesAsGiven = asGiven;
        return this;
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.allocate(Structs.KMIP_CALL);
        structure.set(JAVA_LONG, SIZE, Structs.KMIP_CALL.byteSize());
        structure.set(JAVA_INT, ASYNCHRONOUS, asynchronous);
        marshal.items(structure, EXTENSIONS, extensions.isEmpty() ? null : extensions);
        structure.set(JAVA_BOOLEAN, VALUES_AS_GIVEN, valuesAsGiven);
        return structure;
    }

    /** {@code call} as C, NULL for null. */
    static MemorySegment write(Marshal marshal, Call call) {
        return call == null ? MemorySegment.NULL : call.write(marshal);
    }

    @Override
    public String toString() {
        return Show.structure("Call",
            "asynchronous", asynchronous == 0 ? null : asynchronous,
            "extensions", extensions.isEmpty() ? null : extensions,
            "valuesAsGiven", valuesAsGiven ? true : null);
    }
}
