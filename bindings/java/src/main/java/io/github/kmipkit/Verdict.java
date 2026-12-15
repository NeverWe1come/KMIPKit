package io.github.kmipkit;

import java.util.Objects;

/**
 * What a {@link RequestHook} says of a request message: send it as it is,
 * refuse it, or send another in its place (docs/request-hook.md).
 */
public sealed interface Verdict permits Verdict.Send, Verdict.Refuse, Verdict.Fill {
    /**
     * Send the message as it is.
     *
     * @return the verdict
     */
    static Verdict send() {
        return Send.SEND;
    }

    /**
     * Do not send it: the call throws a {@link KmipLibraryException} of the
     * kind {@link ErrorKind#REFUSED}, whose message carries {@code reason}.
     *
     * @param reason why, for whoever reads the error
     * @return the verdict
     */
    static Verdict refuse(String reason) {
        return new Refuse(reason);
    }

    /**
     * Send {@code message} instead: the same message with fields added. Only
     * its batch items are taken, and they may only add to what the program
     * wrote; anything else makes the call throw {@link ErrorKind#REFUSED}.
     *
     * @param message the request message to send
     * @return the verdict
     */
    static Verdict fill(Item message) {
        return new Fill(message);
    }

    /** Send the message as it is. */
    enum Send implements Verdict {
        /** The one verdict that sends. */
        SEND
    }

    /**
     * Refuse the message.
     *
     * @param reason why
     */
    record Refuse(String reason) implements Verdict {
        /**
         * Checks the reason.
         *
         * @param reason why
         */
        public Refuse {
            Objects.requireNonNull(reason, "reason");
        }
    }

    /**
     * Send another message.
     *
     * @param message the request message to send
     */
    record Fill(Item message) implements Verdict {
        /**
         * Checks the message.
         *
         * @param message the request message to send
         */
        public Fill {
            Objects.requireNonNull(message, "message");
        }
    }
}
