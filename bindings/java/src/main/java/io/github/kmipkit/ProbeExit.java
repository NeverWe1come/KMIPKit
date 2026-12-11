package io.github.kmipkit;

import java.util.List;

/**
 * How a run of the {@link Probe} ended: the exit code of its command.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares.
 */
public final class ProbeExit {
    /**
     * Every setting was decided, and nothing of the probe's own that can be
     * used is left on the server.
     */
    public static final ProbeExit DONE = new ProbeExit(Abi.PROBE_EXIT_DONE, "DONE");

    /**
     * The run could not be done or was stopped, or it may have left an
     * object that can still be used: {@link ProbeResult#problems()} says
     * which.
     */
    public static final ProbeExit FAILED = new ProbeExit(Abi.PROBE_EXIT_FAILED, "FAILED");

    /**
     * Something needs a person: no value of a setting works, two ways of
     * talking to the server need different values, or the profile could not
     * be written.
     */
    public static final ProbeExit NEEDS_PERSON = new ProbeExit(Abi.PROBE_EXIT_NEEDS_PERSON, "NEEDS_PERSON");

    private static final List<ProbeExit> KNOWN = List.of(DONE, FAILED, NEEDS_PERSON);

    private final int number;
    private final String name;

    private ProbeExit(int number, String name) {
        this.number = number;
        this.name = name;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_PROBE_EXIT_*}).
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
    public static ProbeExit of(int number) {
        for (ProbeExit value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new ProbeExit(number, "ProbeExit " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ProbeExit value && value.number == number;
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
