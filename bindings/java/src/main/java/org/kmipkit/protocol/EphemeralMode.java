package org.kmipkit.protocol;

/**
 * KMIP 3.0 Ephemeral enumeration values (OASIS KMIP 3.0 §11.21, Table 565).
 *
 * <p>The value selects which Response Payload fields the server omits before
 * returning the response to the client.
 */
public final class EphemeralMode {
    private EphemeralMode() {}

    /** Omit the Data field from the response payload. */
    public static final long DATA = 0x00000001L;

    /** Return an empty response payload. */
    public static final long EMPTY = 0x00000002L;

    /** Return only the Unique Identifier in the response payload. */
    public static final long UNIQUE_IDENTIFIER = 0x00000003L;

    /** @deprecated Use {@link #DATA}; KMIP 3.0 does not define this name. */
    @Deprecated
    public static final long NO = DATA;

    /** @deprecated Use {@link #EMPTY}; KMIP 3.0 does not define this name. */
    @Deprecated
    public static final long IMMEDIATE = EMPTY;

    /** @deprecated Use {@link #UNIQUE_IDENTIFIER}; KMIP 3.0 does not define this name. */
    @Deprecated
    public static final long RETAIN_ON_FAILURE = UNIQUE_IDENTIFIER;

    /**
     * Returns the KMIP 3.0 catalog name, or null for an unknown raw value.
     */
    public static String name(long raw) {
        return KmipValues.v3_0EphemeralName(raw);
    }
}
