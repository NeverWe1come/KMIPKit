package io.github.kmipkit;

/**
 * What a request added to a {@link Batch} gives: what to ask its result with
 * ({@link BatchResults#get(Receipt)}).
 *
 * @param <R> the response of its operation
 */
public final class Receipt<R extends Response> {
    private final Batch batch;
    private final long number;
    private final Request<R> request;

    Receipt(Batch batch, long number, Request<R> request) {
        this.batch = batch;
        this.number = number;
        this.request = request;
    }

    Batch batch() {
        return batch;
    }

    /**
     * The number the library gave it: its place in the batch.
     *
     * @return the number
     */
    public long number() {
        return number;
    }

    /**
     * The operation ({@link io.github.kmipkit.spec.Operation}).
     *
     * @return the operation
     */
    public int operation() {
        return request.operation();
    }

    Request<R> request() {
        return request;
    }

    @Override
    public String toString() {
        return "Receipt[" + number + ", operation " + request.operation() + "]";
    }
}
