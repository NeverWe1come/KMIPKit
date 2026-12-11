package io.github.kmipkit;

import java.util.List;

/**
 * What KMIP says of something the {@link Probe} saw of the server.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares.
 */
public final class ProbeVerdict {
    /**
     * It is as KMIP says.
     */
    public static final ProbeVerdict AS_STANDARD = new ProbeVerdict(Abi.PROBE_VERDICT_AS_STANDARD, "AS_STANDARD");

    /**
     * It departs from KMIP, and no setting changes it.
     */
    public static final ProbeVerdict DEVIATES = new ProbeVerdict(Abi.PROBE_VERDICT_DEVIATES, "DEVIATES");

    /**
     * The server does not have it and says so, as KMIP allows.
     */
    public static final ProbeVerdict NOT_SUPPORTED = new ProbeVerdict(Abi.PROBE_VERDICT_NOT_SUPPORTED, "NOT_SUPPORTED");

    /**
     * The answer does not tell: a permission that is missing, a connection
     * that failed.
     */
    public static final ProbeVerdict UNCLEAR = new ProbeVerdict(Abi.PROBE_VERDICT_UNCLEAR, "UNCLEAR");

    private static final List<ProbeVerdict> KNOWN = List.of(AS_STANDARD, DEVIATES, NOT_SUPPORTED, UNCLEAR);

    private final int number;
    private final String name;

    private ProbeVerdict(int number, String name) {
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
    public static ProbeVerdict of(int number) {
        for (ProbeVerdict value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new ProbeVerdict(number, "ProbeVerdict " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ProbeVerdict value && value.number == number;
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
