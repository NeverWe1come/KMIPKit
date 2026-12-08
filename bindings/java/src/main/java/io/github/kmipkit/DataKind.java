package io.github.kmipkit;

/** The kinds of the <em>Data</em> of a cryptographic operation ({@code kmip_data.kind} in C). */
public enum DataKind {
    /** The data is the bytes. */
    BYTES(Abi.DATA_BYTES),

    /** The output of an earlier operation of the batch: a value of the <em>Data</em> enumeration. */
    OUTPUT_OF(Abi.DATA_OUTPUT_OF),

    /** The nth data of the batch. */
    INDEX(Abi.DATA_INDEX);

    private final int number;

    DataKind(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_DATA_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static DataKind of(int number) {
        for (DataKind value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no DataKind is " + number);
    }
}
