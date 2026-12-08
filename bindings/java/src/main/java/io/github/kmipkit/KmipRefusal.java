package io.github.kmipkit;

/**
 * Thrown by a {@link Handler} to refuse what the server sent: the server
 * receives a failure with this <em>Result Reason</em> and message.
 * Anything else a handler throws is answered as a General Failure.
 */
public class KmipRefusal extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** The reason, a value of {@link io.github.kmipkit.spec.ResultReason}. */
    private final int resultReason;

    /**
     * A refusal.
     *
     * @param resultReason the <em>Result Reason</em>
     *     ({@link io.github.kmipkit.spec.ResultReason}); not 0
     * @param message the <em>Result Message</em>, or null
     */
    public KmipRefusal(int resultReason, String message) {
        super(message);
        if (resultReason == 0) {
            throw new IllegalArgumentException("a refusal needs a result reason");
        }
        this.resultReason = resultReason;
    }

    /**
     * The <em>Result Reason</em> the server receives.
     *
     * @return the reason
     */
    public int resultReason() {
        return resultReason;
    }
}
