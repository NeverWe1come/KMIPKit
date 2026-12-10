package io.github.kmipkit;

import java.lang.foreign.MemorySegment;

/**
 * An error of the server: it answered in KMIP, and its answer is not a
 * success. It refused or failed ({@link ErrorKind#SERVER}, with its
 * {@link #resultReason()} and {@link #resultMessage()}), left the request
 * pending ({@link ErrorKind#PENDING}, with a {@link #correlationValue()} to
 * poll), or skipped it in a batch ({@link ErrorKind#NOT_PERFORMED}). Its
 * message starts with {@code KMIP server: } and names the operation, the
 * reason and the server's own words:
 * {@code KMIP server: Get refused (Item Not Found): "no object with id 42"}.
 */
public class KmipServerException extends KmipException {
    private static final long serialVersionUID = 1L;

    /**
     * An error of the server, made by a program (a test, a layer of its
     * own): the message is taken as it is, and nothing of a server's answer
     * is in it.
     *
     * @param kind what kind of failure it is: one whose origin is the server
     * @param message what happened
     * @throws IllegalArgumentException if the kind is the library's
     */
    public KmipServerException(ErrorKind kind, String message) {
        super(checked(kind), message);
    }

    KmipServerException(int status, MemorySegment error) {
        super(status, error);
    }

    private static ErrorKind checked(ErrorKind kind) {
        if (kind != null && Origin.of(kind) != Origin.SERVER) {
            throw new IllegalArgumentException(kind + " is an error of the library, not of the server");
        }
        return kind;
    }
}
