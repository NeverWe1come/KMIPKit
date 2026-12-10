package io.github.kmipkit.verify;

import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.spec.Tag;

/**
 * What a check found. Immutable; {@link #text()} is the outcome in one line,
 * as the report shows it.
 */
public final class Outcome {
    /** The kinds of outcome. */
    public enum Kind {
        /** The server did it and the result is right. */
        PASS("pass"),
        /** The server refused or failed: Result Status other than Success. */
        REFUSED("server refuses"),
        /** The library could not write the request or read the response. */
        LIBRARY("library error"),
        /** Everything was exchanged, and the result is not what it must be. */
        WRONG("wrong result"),
        /** The library says the request does not exist in this KMIP version. */
        NOT_IN_VERSION("not in this version"),
        /** The message could not be exchanged. */
        TRANSPORT("transport error"),
        /** The check passes only the flexible way; {@link #standard()} is the outcome of the standard way. */
        FLEXIBLE("pass, flexible only");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        /** A short name of the kind of outcome: "pass", "server refuses"... */
        public String label() {
            return label;
        }
    }

    private static final Outcome PASS = new Outcome(Kind.PASS, null, null, null, null, "pass");

    private final Kind kind;
    private final String step;
    private final String reason;
    private final String message;
    private final Outcome standard;
    private final String text;

    private Outcome(Kind kind, String step, String reason, String message, Outcome standard, String text) {
        this.kind = kind;
        this.step = step;
        this.reason = reason;
        this.message = message;
        this.standard = standard;
        this.text = text;
    }

    public static Outcome pass() {
        return PASS;
    }

    /**
     * The server refused {@code step}: {@code reason} is the name of its
     * Result Reason ("no Result Reason" if it had none) and {@code message}
     * its Result Message ("" if none).
     */
    public static Outcome refused(String step, String reason, String message) {
        return new Outcome(Kind.REFUSED, step, reason, message, null,
            "server refuses " + step + ": " + reason + ": " + message);
    }

    /** The server refused {@code step} with this Result Reason (0: none) and Result Message (may be null). */
    public static Outcome refused(String step, int reason, String message) {
        return refused(step, reasonName(reason), message != null ? message : "");
    }

    /** The library failed at {@code step}: {@code error} says how. */
    public static Outcome library(String step, String error) {
        return new Outcome(Kind.LIBRARY, step, null, null, null, "library error at " + step + ": " + error);
    }

    public static Outcome wrong(String what) {
        return new Outcome(Kind.WRONG, null, null, null, null, "wrong result: " + what);
    }

    public static Outcome notInVersion(String what) {
        return new Outcome(Kind.NOT_IN_VERSION, null, null, null, null, "not in this version: " + what);
    }

    public static Outcome transport(String step, String error) {
        return new Outcome(Kind.TRANSPORT, step, null, null, null, "transport error at " + step + ": " + error);
    }

    /** Passed only the flexible way; {@code standard} is how the standard way ended. */
    public static Outcome flexible(Outcome standard) {
        return new Outcome(Kind.FLEXIBLE, null, null, null, standard,
            "pass only the flexible way; the standard way: " + standard.text);
    }

    /** The name of a Result Reason as the report prints it. */
    static String reasonName(int reason) {
        if (reason == 0) {
            return "no Result Reason";
        }
        String name = Kmip.valueName(Tag.RESULT_REASON, reason);
        return name != null ? name : String.format("0x%08X", reason);
    }

    /** Whether {@code kind} is a failure of the transport: the message could not be exchanged. */
    static boolean isTransportFailure(ErrorKind kind) {
        return kind == ErrorKind.CONFIGURATION || kind == ErrorKind.CONNECTION || kind == ErrorKind.TIMEOUT
            || kind == ErrorKind.TLS || kind == ErrorKind.HTTP;
    }

    /**
     * What a failed call means for the check that made it: the same
     * classification as the C verifier, from the kind of the error.
     */
    public static Outcome of(String step, KmipException error) {
        String message = error.getMessage() != null ? error.getMessage() : "no details";
        ErrorKind kind = error.kind();
        if (kind == ErrorKind.SERVER) {
            return refused(step, error.resultReason(), error.resultMessage());
        }
        if (kind == ErrorKind.INVALID_REQUEST && error.isNotInVersion()) {
            return notInVersion(message);
        }
        if (isTransportFailure(kind)) {
            return transport(step, message);
        }
        if (kind == ErrorKind.INVALID_REQUEST || kind == ErrorKind.INVALID_ARGUMENT) {
            // Nothing was sent.
            return library(step, "the request cannot be encoded: " + message);
        }
        // The detail says where in the answer, and what was found.
        String where = error.detail() != null ? " (" + error.detail() + ")" : "";
        return library(step, "the response cannot be read: " + message + where);
    }

    public Kind kind() {
        return kind;
    }

    /** The step that failed (REFUSED, LIBRARY, TRANSPORT); else null. */
    public String step() {
        return step;
    }

    /** The name of the Result Reason (REFUSED); else null. */
    public String reason() {
        return reason;
    }

    /** The Result Message (REFUSED; "" if the server sent none); else null. */
    public String message() {
        return message;
    }

    /** The outcome of the standard way (FLEXIBLE); else null. */
    public Outcome standard() {
        return standard;
    }

    /** The outcome in one line, as the report shows it. */
    public String text() {
        return text;
    }

    /** The check passes, the standard way or the flexible one. */
    public boolean isPass() {
        return kind == Kind.PASS || kind == Kind.FLEXIBLE;
    }

    /** The check passes with the library as it is by default. */
    public boolean isStandardPass() {
        return kind == Kind.PASS;
    }

    /** The server refused a request. */
    public boolean isRefused() {
        return kind == Kind.REFUSED;
    }

    /** The server answered Operation Not Supported. */
    public boolean isNotSupported() {
        return kind == Kind.REFUSED && "Operation Not Supported".equals(reason);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Outcome o && o.kind == kind && o.text.equals(text);
    }

    @Override
    public int hashCode() {
        return kind.hashCode() * 31 + text.hashCode();
    }

    @Override
    public String toString() {
        return text;
    }
}
