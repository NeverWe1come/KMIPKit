package io.github.kmipkit;

/**
 * What the {@link Probe} found for a setting.
 */
public enum ProbeOutcome {
    /**
     * The value of the standard worked everywhere it was tried.
     */
    STANDARD_WORKS(Abi.PROBE_OUTCOME_STANDARD_WORKS),

    /**
     * The server needs {@link ProbeFinding#value()}.
     */
    NEEDS(Abi.PROBE_OUTCOME_NEEDS),

    /**
     * No value worked somewhere: for a person.
     */
    NO_VALUE_WORKS(Abi.PROBE_OUTCOME_NO_VALUE_WORKS),

    /**
     * No answer needed anything but the standard.
     */
    NOT_OBSERVED(Abi.PROBE_OUTCOME_NOT_OBSERVED),

    /**
     * Not measured: {@link ProbeFinding#why()} says the reason.
     */
    NOT_PROBED(Abi.PROBE_OUTCOME_NOT_PROBED),

    /**
     * One way of talking to the server needs a value that another refuses,
     * as {@link ProbeFinding#why()} says: for a person.
     */
    CONFLICT(Abi.PROBE_OUTCOME_CONFLICT);

    private final int number;

    ProbeOutcome(int number) {
        this.number = number;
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
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static ProbeOutcome of(int number) {
        for (ProbeOutcome value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ProbeOutcome is " + number);
    }
}
