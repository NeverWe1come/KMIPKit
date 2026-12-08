package io.github.kmipkit;

import java.util.Arrays;
import java.util.Objects;

/**
 * The <em>Data</em> of a cryptographic operation: bytes ({@link #of(byte[])})
 * or, in a batch, data an earlier operation of it produced.
 *
 * @param bytes the bytes, for {@link DataKind#BYTES}; null otherwise
 * @param kind which form it is
 * @param number the value of the <em>Data</em> enumeration
 *     ({@link DataKind#OUTPUT_OF}) or the index ({@link DataKind#INDEX})
 */
public record OperationData(byte[] bytes, DataKind kind, int number) {
    /** Checks that the data has what its kind needs. */
    public OperationData {
        Objects.requireNonNull(kind, "kind");
        if (kind == DataKind.BYTES && bytes == null) {
            throw new IllegalArgumentException("data of kind BYTES has bytes");
        }
    }

    /**
     * The bytes. They are not copied: they are read when the request is sent.
     *
     * @param bytes the data
     * @return the data
     */
    public static OperationData of(byte[] bytes) {
        return new OperationData(Objects.requireNonNull(bytes, "bytes"), DataKind.BYTES, 0);
    }

    /**
     * The output of an earlier operation of the batch.
     *
     * @param value a value of {@link io.github.kmipkit.spec.Data}
     * @return the data
     */
    public static OperationData outputOf(int value) {
        return new OperationData(null, DataKind.OUTPUT_OF, value);
    }

    /**
     * The nth data of the batch.
     *
     * @param index the index
     * @return the data
     */
    public static OperationData index(int index) {
        return new OperationData(null, DataKind.INDEX, index);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof OperationData that
            && Arrays.equals(bytes, that.bytes)
            && kind == that.kind
            && number == that.number;
    }

    @Override
    public int hashCode() {
        return 31 * (31 * Arrays.hashCode(bytes) + kind.hashCode()) + number;
    }

    /** The kind, and how many bytes: never the bytes, which may be secret. */
    @Override
    public String toString() {
        return kind == DataKind.BYTES ? "<" + bytes.length + " bytes>" : kind + ":" + number;
    }
}
