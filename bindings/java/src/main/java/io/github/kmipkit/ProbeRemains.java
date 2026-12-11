package io.github.kmipkit;

import java.util.List;

/**
 * What remains on the server of an object the {@link Probe} made.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares.
 */
public final class ProbeRemains {
    /**
     * The server knows nothing of the object.
     */
    public static final ProbeRemains NOTHING = new ProbeRemains(Abi.PROBE_REMAINS_NOTHING, "NOTHING");

    /**
     * The server keeps a record of it in the state <em>Destroyed</em>, which
     * KMIP allows, and gives nothing that can be used.
     */
    public static final ProbeRemains RECORD = new ProbeRemains(Abi.PROBE_REMAINS_RECORD, "RECORD");

    /**
     * <em>Get</em> gives nothing, and the server does not say whether it
     * keeps a record.
     */
    public static final ProbeRemains UNUSABLE = new ProbeRemains(Abi.PROBE_REMAINS_UNUSABLE, "UNUSABLE");

    /**
     * The object can still be used, or the server did not say that it
     * cannot: {@link Probe#cleanup} tries again.
     */
    public static final ProbeRemains LEFT = new ProbeRemains(Abi.PROBE_REMAINS_LEFT, "LEFT");

    private static final List<ProbeRemains> KNOWN = List.of(NOTHING, RECORD, UNUSABLE, LEFT);

    private final int number;
    private final String name;

    private ProbeRemains(int number, String name) {
        this.number = number;
        this.name = name;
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
     * The one with that number: a constant of this class, if it is one's.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     */
    public static ProbeRemains of(int number) {
        for (ProbeRemains value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new ProbeRemains(number, "ProbeRemains " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ProbeRemains value && value.number == number;
    }

    @Override
    public int hashCode() {
        return number;
    }

    /**
     * Its name, as that of the constant.
     *
     * @return the name
     */
    @Override
    public String toString() {
        return name;
    }
}
