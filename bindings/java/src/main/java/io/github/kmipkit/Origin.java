package io.github.kmipkit;

/**
 * Where an error comes from: the library, with no KMIP answer to act on, or
 * the server, whose KMIP answer is not a success. The first question a
 * program handling a {@link KmipException} asks; which {@link ErrorKind} has
 * which origin never changes (docs/diagnostics.md, decision 0032).
 *
 * <p>Two {@code catch} blocks ask it too: a {@link KmipServerException} is
 * the server's, a {@link KmipLibraryException} the library's.
 */
public enum Origin {
    /**
     * The library: its own refusal of a request, a setting, the network, TLS,
     * a timeout, an answer that is not valid KMIP, the pool, a mistake of the
     * program ({@link ErrorKind#INVALID_ARGUMENT}) or a defect of the library
     * ({@link ErrorKind#INTERNAL}). The message starts with {@code KMIPKit: }.
     */
    LIBRARY(Abi.ORIGIN_LIBRARY),

    /**
     * The server: it answered in KMIP, and its answer is not a success
     * ({@link ErrorKind#SERVER}, {@link ErrorKind#PENDING},
     * {@link ErrorKind#NOT_PERFORMED}). The message starts with
     * {@code KMIP server: }.
     */
    SERVER(Abi.ORIGIN_SERVER);

    private final int number;

    Origin(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_ORIGIN_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * Where an error of this kind comes from.
     *
     * @param kind the kind
     * @return its origin
     */
    public static Origin of(ErrorKind kind) {
        return switch (kind) {
            case SERVER, PENDING, NOT_PERFORMED -> SERVER;
            default -> LIBRARY;
        };
    }
}
