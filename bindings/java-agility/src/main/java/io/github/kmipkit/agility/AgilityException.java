package io.github.kmipkit.agility;

import java.lang.foreign.MemorySegment;

/**
 * What went wrong in a call of kmipkit-agility: its status (the numbers of
 * {@code kmipkit_agility.h}: {@link #INVALID_POLICY}, {@link #REFUSED}...),
 * and for a policy that cannot be read, where in its text.
 */
public final class AgilityException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** A server profile that does not exist, or a setting that cannot be used. */
    public static final int CONFIGURATION = 1;
    /**
     * A request that cannot be made in the KMIP version asked for, such as
     * a recipe's attribute that version does not have.
     */
    public static final int INVALID_REQUEST = 5;
    /** The guard refused: no policy in force has the recipe, or its policy is deprecated. */
    public static final int REFUSED = 14;
    /** An argument that cannot be used. */
    public static final int INVALID_ARGUMENT = 100;
    /** What the library, or this package, did not expect, such as an answer of a newer library. */
    public static final int INTERNAL = 101;
    /** A policy that cannot be read or is not valid. */
    public static final int INVALID_POLICY = 120;
    /** A file that cannot be read or written. */
    public static final int IO = 121;
    /**
     * A key that cannot be read, or a signature that cannot be made. A signed
     * policy whose signature is missing, of a key not trusted, or wrong is
     * {@link #INVALID_POLICY}.
     */
    public static final int SIGNATURE = 122;
    /** A store's source could not give its policies the first time. */
    public static final int UNAVAILABLE = 123;
    /**
     * {@link Admin#deprecate} or {@link Admin#restore} could not write the new
     * version, or {@link Admin#checkWithServer} has no answers.
     */
    public static final int FAILED = 124;
    /**
     * No <em>Active</em> key has the name; if a <em>Pre-Active</em> one has,
     * the message has its identifier.
     */
    public static final int NOT_FOUND = 125;
    /** More than one <em>Active</em> key has the name. */
    public static final int SEVERAL = 126;
    /** The key is not what the recipe says, or its mark names another recipe. */
    public static final int NOT_AS_RECIPE = 127;
    /** The server did not say something that has to be known, or says what cannot be. */
    public static final int NOT_KNOWN = 128;
    /** The new key could not protect data, for the dates it takes from the old one. */
    public static final int EXPIRED = 129;
    /** The failure of a request, told to the library, ends the task: that failure is thrown. */
    static final int SENDING = 130;

    /** The status. */
    private final int status;
    /** The line of the problem in the policy, from 1; 0 if none. */
    private final long line;
    /** Its column, from 1; 0 if none. */
    private final long column;
    /** The key of the policy it is in ({@code rules[2].allow}), or "". */
    private final String key;

    AgilityException(int status, String message, long line, long column, String key) {
        super(message);
        this.status = status;
        this.line = line;
        this.column = column;
        this.key = key == null ? "" : key;
    }

    /** The exception of {@code error} (a kmip_agility_error, then freed). */
    static AgilityException from(int status, MemorySegment error) {
        if (error.equals(MemorySegment.NULL)) {
            return new AgilityException(status, "kmipkit-agility: status " + status, 0, 0, "");
        }
        try {
            return new AgilityException(
                status,
                Native.text((MemorySegment) Native.get(Native.ERROR_MESSAGE, error)),
                (long) Native.get(Native.ERROR_LINE, error),
                (long) Native.get(Native.ERROR_COLUMN, error),
                Native.text((MemorySegment) Native.get(Native.ERROR_KEY, error)));
        } finally {
            Native.run(Native.ERROR_FREE, error);
        }
    }

    /**
     * The status: one of the constants of this class, or another of the
     * core's.
     *
     * @return the status
     */
    public int status() {
        return status;
    }

    /**
     * For a policy that cannot be read, the line of the problem, from 1.
     *
     * @return the line, or 0
     */
    public long line() {
        return line;
    }

    /**
     * Its column, from 1.
     *
     * @return the column, or 0
     */
    public long column() {
        return column;
    }

    /**
     * The key of the policy the problem is in ({@code rules[2].allow}).
     *
     * @return the key, or ""
     */
    public String key() {
        return key;
    }
}
