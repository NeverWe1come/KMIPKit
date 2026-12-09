package io.github.kmipkit;

/**
 * Whether a structure is written with its type in JSON and XML. A setting of a
 * connection ({@link ClientOptions}), a call ({@link Call}) or a batch ({@link
 * Batch}); see docs/profiles.md.
 */
public enum StructureTypes {
    /**
     * Without it (the default): the KMIP Profiles make it optional, and the
     * messages of their test cases leave it out.
     */
    OMITTED(Abi.STRUCTURE_TYPES_OMITTED),

    /**
     * With it ({@code "type":"Structure"}, {@code type="Structure"}), for a
     * server that wants every item to say its type.
     */
    WRITTEN(Abi.STRUCTURE_TYPES_WRITTEN);

    private final int number;

    StructureTypes(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_STRUCTURE_TYPES_*}).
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
    public static StructureTypes of(int number) {
        for (StructureTypes value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no StructureTypes is " + number);
    }
}
