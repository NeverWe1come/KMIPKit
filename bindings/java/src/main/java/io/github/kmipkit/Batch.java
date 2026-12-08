package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * Several operations in one message ({@code kmip_batch} in C). Each request
 * added gives a {@link Receipt} to ask its result with once the batch is sent.
 *
 * <pre>{@code
 * try (Batch batch = client.batch()) {
 *     Receipt<ActivateResponse> first = batch.add(new ActivateRequest().uniqueIdentifier(id));
 *     // The object of the previous operation of the batch.
 *     Receipt<GetAttributesResponse> second = batch.add(new GetAttributesRequest()
 *         .uniqueIdentifier(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)));
 *     BatchResults results = batch.send();
 *     GetAttributesResponse attributes = results.get(second);
 * }
 * }</pre>
 *
 * <p>Each result fails as the operation alone would have; one that the server
 * did not do because an earlier one failed is {@link ErrorKind#NOT_PERFORMED}.
 * A batch is for one thread at a time; after it is sent it is empty and can
 * be filled again.
 */
public final class Batch implements AutoCloseable {
    private final Handle handle;
    /** The client it was made for, or null. */
    private final Client client;
    /** The asynchronous pool it was made for, or null. */
    private final AsyncPool pool;
    private final List<Receipt<?>> waiting = new ArrayList<>();
    /** The thread sending it, while {@link #send()} runs; else null. */
    private Thread sender;

    Batch(MemorySegment pointer, Client client, AsyncPool pool) {
        if (pointer.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("the library made no batch");
        }
        this.client = client;
        this.pool = pool;
        // The client or the pool outlives the batch.
        this.handle = new Handle(this, pointer, Native::kmip_batch_free, client != null ? client : pool);
    }

    private synchronized MemorySegment pointer() {
        return handle.get("batch");
    }

    /**
     * Refuses what a function the library calls while the batch is sent (a
     * trace, a transport) would do to it: it would change or free it under
     * the call.
     */
    private void refuseReentry() {
        if (sender == Thread.currentThread()) {
            throw new IllegalStateException("the batch is being sent on this thread: a function the library "
                + "calls cannot use or close it");
        }
    }

    /**
     * What the server does with the rest of the batch when an operation fails.
     *
     * @param option a value of {@link io.github.kmipkit.spec.BatchErrorContinuationOption}
     * @return this batch
     */
    public synchronized Batch onError(int option) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_error_continuation(pointer(), option, error), error);
        }
        return this;
    }

    /**
     * Whether the server may answer later.
     *
     * @param indicator a value of {@link io.github.kmipkit.spec.AsynchronousIndicator}
     * @return this batch
     */
    public synchronized Batch asynchronous(int indicator) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_asynchronous(pointer(), indicator, error), error);
        }
        return this;
    }

    /**
     * Adds a request.
     *
     * @param <R> the response of its operation
     * @param request the request; it is copied, and can be changed afterwards
     * @return what to ask its result with
     * @throws KmipException if the library cannot read it
     */
    public synchronized <R extends Response> Receipt<R> add(Request<R> request) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment receipt = marshal.allocate(JAVA_LONG);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_add(
                pointer(), request.operation(), request.write(marshal), receipt, error), error);
            Receipt<R> added = new Receipt<>(this, receipt.get(JAVA_LONG, 0), request);
            waiting.add(added);
            return added;
        }
    }

    /**
     * Sends the batch and waits for the answer. The batch is left empty.
     *
     * @return the results
     * @throws KmipException if the message could not be exchanged
     * @throws IllegalStateException if the batch is of an asynchronous pool
     */
    public BatchResults send() {
        if (client == null) {
            throw new IllegalStateException("a batch of an asynchronous pool is sent with sendAsync");
        }
        return client.with(() -> {
            synchronized (this) {
                refuseReentry();
                sender = Thread.currentThread();
                try (Marshal marshal = new Marshal()) {
                    MemorySegment out = marshal.pointer();
                    MemorySegment error = marshal.pointer();
                    int status = Native.kmip_batch_send(pointer(), out, error);
                    List<Receipt<?>> sent = new ArrayList<>(waiting);
                    waiting.clear();
                    KmipException.check(status, error);
                    MemorySegment results = out.get(ADDRESS, 0);
                    try {
                        return BatchResults.read(results, sent);
                    } finally {
                        Native.kmip_batch_results_free(results);
                    }
                } finally {
                    sender = null;
                }
            }
        });
    }

    /**
     * Sends a batch of an asynchronous pool without waiting. The batch is left
     * empty and can be closed or filled again at once.
     *
     * @return the results, when they arrive
     * @throws IllegalStateException if the batch is of a client
     */
    public synchronized CompletableFuture<BatchResults> sendAsync() {
        refuseReentry();
        if (pool == null) {
            throw new IllegalStateException("a batch of a client is sent with send");
        }
        List<Receipt<?>> sent = new ArrayList<>(waiting);
        waiting.clear();
        return pool.sendBatch(pointer(), sent);
    }

    /**
     * Frees the batch. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from a function the library
     *     calls while this batch is sent
     */
    @Override
    public synchronized void close() {
        refuseReentry();
        handle.close();
    }

    @Override
    public synchronized String toString() {
        return "Batch[" + waiting.size() + " requests]";
    }
}
