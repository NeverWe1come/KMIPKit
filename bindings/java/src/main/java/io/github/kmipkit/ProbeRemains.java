package io.github.kmipkit;

/**
 * What remains on the server of an object the {@link Probe} made.
 */
public enum ProbeRemains {
    /**
     * The server knows nothing of the object.
     */
    NOTHING(Abi.PROBE_REMAINS_NOTHING),

    /**
     * The server keeps a record of it in the state <em>Destroyed</em>, which
     * KMIP allows, and gives nothing that can be used.
     */
    RECORD(Abi.PROBE_REMAINS_RECORD),

    /**
     * <em>Get</em> gives nothing, and the server does not say whether it
     * keeps a record.
     */
    UNUSABLE(Abi.PROBE_REMAINS_UNUSABLE),

    /**
     * The object can still be used, or the server did not say that it
     * cannot: {@link Probe#cleanup} tries again.
     */
    LEFT(Abi.PROBE_REMAINS_LEFT);

    private final int number;

    ProbeRemains(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_PROBE_REMAINS_*}).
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
    public static ProbeRemains of(int number) {
        for (ProbeRemains value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ProbeRemains is " + number);
    }
}
