package io.github.kmipkit;

/**
 * How a run of the {@link Probe} ended: the exit code of its command.
 */
public enum ProbeExit {
    /**
     * Every setting was decided, and nothing of the probe's own that can be
     * used is left on the server.
     */
    DONE(Abi.PROBE_EXIT_DONE),

    /**
     * The run could not be done or was stopped, or it may have left an
     * object that can still be used: {@link ProbeResult#problems()} says
     * which.
     */
    FAILED(Abi.PROBE_EXIT_FAILED),

    /**
     * Something needs a person: no value of a setting works, two ways of
     * talking to the server need different values, or the profile could not
     * be written.
     */
    NEEDS_PERSON(Abi.PROBE_EXIT_NEEDS_PERSON);

    private final int number;

    ProbeExit(int number) {
        this.number = number;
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
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static ProbeExit of(int number) {
        for (ProbeExit value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ProbeExit is " + number);
    }
}
