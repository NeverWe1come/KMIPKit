package io.github.kmipkit;

/** The kinds of a <em>Unique Identifier</em> ({@code kmip_id.kind} in C). */
public enum IdKind {
    /** The text a server gave: almost every identifier. */
    TEXT(Abi.ID_TEXT),

    /** A <em>Reference</em> (KMIP 3.0). */
    REFERENCE(Abi.ID_REFERENCE),

    /** A <em>Name Reference</em> (KMIP 3.0): the <em>Name</em> of the object. */
    NAME(Abi.ID_NAME),

    /** A value of the <em>Unique Identifier</em> enumeration (ID Placeholder...). */
    PLACEHOLDER(Abi.ID_PLACEHOLDER),

    /** The nth identifier of the batch. */
    INDEX(Abi.ID_INDEX);

    private final int number;

    IdKind(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_ID_*}).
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
    public static IdKind of(int number) {
        for (IdKind value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no IdKind is " + number);
    }
}
