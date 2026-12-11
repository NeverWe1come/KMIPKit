package io.github.kmipkit;

import java.util.List;

/**
 * What the {@link Probe} found for a setting.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares.
 */
public final class ProbeOutcome {
    /**
     * The value of the standard worked everywhere it was tried.
     */
    public static final ProbeOutcome STANDARD_WORKS = new ProbeOutcome(Abi.PROBE_OUTCOME_STANDARD_WORKS, "STANDARD_WORKS");

    /**
     * The server needs {@link ProbeFinding#value()}.
     */
    public static final ProbeOutcome NEEDS = new ProbeOutcome(Abi.PROBE_OUTCOME_NEEDS, "NEEDS");

    /**
     * No value worked somewhere: for a person.
     */
    public static final ProbeOutcome NO_VALUE_WORKS = new ProbeOutcome(Abi.PROBE_OUTCOME_NO_VALUE_WORKS, "NO_VALUE_WORKS");

    /**
     * No answer needed anything but the standard.
     */
    public static final ProbeOutcome NOT_OBSERVED = new ProbeOutcome(Abi.PROBE_OUTCOME_NOT_OBSERVED, "NOT_OBSERVED");

    /**
     * Not measured: {@link ProbeFinding#why()} says the reason.
     */
    public static final ProbeOutcome NOT_PROBED = new ProbeOutcome(Abi.PROBE_OUTCOME_NOT_PROBED, "NOT_PROBED");

    /**
     * One way of talking to the server needs a value that another refuses,
     * as {@link ProbeFinding#why()} says: for a person.
     */
    public static final ProbeOutcome CONFLICT = new ProbeOutcome(Abi.PROBE_OUTCOME_CONFLICT, "CONFLICT");

    private static final List<ProbeOutcome> KNOWN = List.of(STANDARD_WORKS, NEEDS, NO_VALUE_WORKS, NOT_OBSERVED, NOT_PROBED, CONFLICT);

    private final int number;
    private final String name;

    private ProbeOutcome(int number, String name) {
        this.number = number;
        this.name = name;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_PROBE_OUTCOME_*}).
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
    public static ProbeOutcome of(int number) {
        for (ProbeOutcome value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new ProbeOutcome(number, "ProbeOutcome " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ProbeOutcome value && value.number == number;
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
