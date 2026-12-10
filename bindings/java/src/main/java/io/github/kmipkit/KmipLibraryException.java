package io.github.kmipkit;

import java.lang.foreign.MemorySegment;

/**
 * An error of the library: there was no KMIP answer to act on. Its own
 * refusal of a request, a setting, the network, TLS, a timeout, an answer
 * that is not valid KMIP, the pool, a mistake of the program or a defect of
 * the library; {@link #kind()} says which. Its message starts with
 * {@code KMIPKit: }.
 *
 * <pre>{@code
 * try {
 *     client.get(id).send();
 * } catch (KmipServerException refused) {
 *     // The server answered, and refused: act on refused.resultReason().
 * } catch (KmipLibraryException failed) {
 *     // No answer to act on: failed.kind() says what failed.
 * }
 * }</pre>
 */
public class KmipLibraryException extends KmipException {
    private static final long serialVersionUID = 1L;

    /**
     * An error of the library, made by a program (a test, a layer of its
     * own): the message is taken as it is.
     *
     * @param kind what kind of failure it is: one whose origin is the library
     * @param message what happened
     * @throws IllegalArgumentException if the kind is the server's
     */
    public KmipLibraryException(ErrorKind kind, String message) {
        super(checked(kind), message);
    }

    KmipLibraryException(ErrorKind kind, String message, String hint) {
        super(checked(kind), message, hint);
    }

    KmipLibraryException(int status, MemorySegment error) {
        super(status, error);
    }

    private static ErrorKind checked(ErrorKind kind) {
        if (kind != null && Origin.of(kind) != Origin.LIBRARY) {
            throw new IllegalArgumentException(kind + " is an error of the server, not of the library");
        }
        return kind;
    }
}
