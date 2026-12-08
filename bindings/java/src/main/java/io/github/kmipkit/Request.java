package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;

/**
 * The request of an operation: what {@link Client#send(Request)} sends.
 * There is one class for each operation of KMIP, generated from the C ABI
 * ({@link GetRequest}, {@link CreateRequest}...), and only those: the
 * constructor is not visible outside the package.
 *
 * @param <R> the response of the operation
 */
public abstract class Request<R extends Response> {

    /** Only the generated requests extend it. */
    Request() {}

    /**
     * The operation ({@link io.github.kmipkit.spec.Operation}).
     *
     * @return the number of the operation
     */
    public abstract int operation();

    /** The C structure of the request, in memory of {@code marshal}. */
    abstract MemorySegment write(Marshal marshal);

    /** The layout of the C structure of the response. */
    abstract StructLayout responseLayout();

    /** The response, read from its C structure. */
    abstract R read(MemorySegment structure);
}
