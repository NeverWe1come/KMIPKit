package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Objects;
import java.util.Optional;

/**
 * Why a call failed: what kind of failure it was ({@link #kind()}, the
 * numbered {@code kmip_status} of the C ABI), what happened, what may fix it,
 * and, when the server refused, its <em>Result Status</em>, <em>Result
 * Reason</em> and <em>Result Message</em>.
 *
 * <p>A request the server left pending ({@link ErrorKind#PENDING}) is one too:
 * not a failure, but no response yet; {@link #correlationValue()} is what to
 * give to Poll.
 *
 * <p>An answer that arrived and could not be read ({@link ErrorKind#INVALID_RESPONSE})
 * is shown by nothing here but {@link #unreadAnswer()}, and only if the call
 * was told to keep it: it can hold secrets.
 */
public class KmipException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final ErrorKind kind;
    private final String hint;
    private final int resultStatus;
    private final int resultReason;
    private final String resultMessage;
    private final byte[] correlationValue;
    private final boolean nothingWasSent;
    private final boolean connectionFailure;
    private final boolean notInVersion;
    /** Transient: serializing the exception does not carry the answer, which can hold secrets. */
    private final transient UnreadAnswer unreadAnswer;

    /**
     * An error of the binding itself, with nothing from the library: what it
     * was given cannot be used ({@link ErrorKind#INVALID_ARGUMENT}), for
     * example.
     *
     * @param kind what kind of failure it is
     * @param message what happened
     */
    public KmipException(ErrorKind kind, String message) {
        this(kind, message, null);
    }

    /** An error of the binding itself, with a hint. */
    KmipException(ErrorKind kind, String message, String hint) {
        super(message);
        this.kind = Objects.requireNonNull(kind, "kind");
        this.hint = hint;
        this.resultStatus = 0;
        this.resultReason = 0;
        this.resultMessage = null;
        this.correlationValue = new byte[0];
        this.nothingWasSent = kind == ErrorKind.INVALID_ARGUMENT || kind == ErrorKind.LISTENER_CLOSED;
        this.connectionFailure = false;
        this.notInVersion = false;
        this.unreadAnswer = null;
    }

    private KmipException(int status, MemorySegment error) {
        super(status == ErrorKind.INVALID_ARGUMENT.number()
            ? CNames.argument(message(status, error))
            : CNames.translate(message(status, error)));
        this.kind = ErrorKind.of(status);
        this.hint = CNames.translate(Read.cText(Native.kmip_error_hint(error)));
        this.resultStatus = Native.kmip_error_result_status(error);
        this.resultReason = Native.kmip_error_result_reason(error);
        this.resultMessage = Read.cText(Native.kmip_error_result_message(error));
        byte[] correlation;
        try (Arena arena = Arena.ofConfined()) {
            correlation = Read.bytes(Native.kmip_error_correlation_value(arena, error), 0);
        }
        this.correlationValue = correlation == null ? new byte[0] : correlation;
        this.nothingWasSent = Native.kmip_error_nothing_was_sent(error);
        this.connectionFailure = Native.kmip_error_is_connection_failure(error);
        this.notInVersion = Native.kmip_error_is_not_in_version(error);
        this.unreadAnswer = unreadAnswer(error);
    }

    /**
     * A copy of the answer the error kept, or null: the error is freed once
     * the exception is made, and erases its own copy then.
     */
    private static UnreadAnswer unreadAnswer(MemorySegment error) {
        byte[] text = Read.cTextBytes(Native.kmip_error_unread_answer_text(error));
        if (text == null) {
            return null;
        }
        byte[] bytes;
        try (Arena arena = Arena.ofConfined()) {
            bytes = Read.bytes(Native.kmip_error_unread_answer(arena, error), 0);
        }
        return new UnreadAnswer(
            Encoding.of(Native.kmip_error_unread_answer_encoding(error)),
            bytes == null ? new byte[0] : bytes,
            Native.kmip_error_unread_answer_length(error),
            text);
    }

    private static String message(int status, MemorySegment error) {
        String message = Read.cText(Native.kmip_error_message(error));
        if (message != null) {
            return message;
        }
        String name = Read.cText(Native.kmip_status_name(status));
        return name != null ? name : "status " + status;
    }

    /**
     * The {@code KmipException} inside what a future of an {@link AsyncPool}
     * threw or gave: {@code failure} itself if it is one, or the one it wraps
     * in a {@link java.util.concurrent.CompletionException} ({@code join()},
     * and what {@code exceptionally} and {@code handle} receive from an
     * earlier stage) or an {@link java.util.concurrent.ExecutionException}
     * ({@code get()}), however many of those wrap it. Empty for any other
     * failure, and for a {@code KmipException} that another exception wraps:
     * only the wrappers of futures are looked into.
     *
     * <pre>{@code
     * try {
     *     pool.get(id).send().join();
     * } catch (CompletionException failure) {
     *     KmipException error = KmipException.from(failure).orElseThrow(() -> failure);
     *     System.err.println(error.kind() + ": " + error.getMessage());
     * }
     * }</pre>
     *
     * @param failure what was thrown, or null
     * @return the {@code KmipException}, if that is what failed
     */
    public static Optional<KmipException> from(Throwable failure) {
        Throwable inside = failure;
        while (inside instanceof java.util.concurrent.CompletionException
            || inside instanceof java.util.concurrent.ExecutionException) {
            if (inside.getCause() == null || inside.getCause() == inside) {
                return Optional.empty();
            }
            inside = inside.getCause();
        }
        return inside instanceof KmipException error ? Optional.of(error) : Optional.empty();
    }

    /**
     * The exception for an error the library lent (the one a completion
     * function receives): read, not freed.
     */
    static KmipException lent(int status, MemorySegment error) {
        return new KmipException(status, error);
    }

    /**
     * Throws the error of a call that returned {@code status}, whose details
     * are where {@code slot} points, and frees them. Does nothing if the call
     * worked.
     */
    static void check(int status, MemorySegment slot) {
        if (status == 0) {
            return;
        }
        MemorySegment error = slot.get(ADDRESS, 0);
        try {
            throw new KmipException(status, error);
        } finally {
            Native.kmip_error_free(error);
        }
    }

    /**
     * What kind of failure it was.
     *
     * @return the kind
     */
    public ErrorKind kind() {
        return kind;
    }

    /**
     * The {@code kmip_status} the call returned: {@code kind().number()}.
     *
     * @return the status
     */
    public int status() {
        return kind.number();
    }

    /**
     * The name of the status ({@code "SERVER"}, {@code "TIMEOUT"}...).
     *
     * @return the name
     */
    public String statusName() {
        String name = Read.cText(Native.kmip_status_name(kind.number()));
        return name != null ? name : kind.name();
    }

    /**
     * What may fix it, or null if the library has nothing to add.
     *
     * @return the hint, or null
     */
    public String hint() {
        return hint;
    }

    /**
     * The <em>Result Status</em> of the server's answer, or 0 if the error is
     * not the server's ({@link io.github.kmipkit.spec.ResultStatus}).
     *
     * @return the result status, or 0
     */
    public int resultStatus() {
        return resultStatus;
    }

    /**
     * The <em>Result Reason</em> of the server's answer, or 0 if there is none
     * ({@link io.github.kmipkit.spec.ResultReason}).
     *
     * @return the result reason, or 0
     */
    public int resultReason() {
        return resultReason;
    }

    /**
     * The <em>Result Message</em> of the server's answer, or null.
     *
     * @return the result message, or null
     */
    public String resultMessage() {
        return resultMessage;
    }

    /**
     * The <em>Asynchronous Correlation Value</em> of an operation the server left
     * pending ({@link ErrorKind#PENDING}): what to give to Poll. Empty otherwise.
     *
     * @return a copy of the value
     */
    public byte[] correlationValue() {
        return correlationValue.clone();
    }

    /**
     * Whether it is certain that the server received nothing: the request can
     * be sent again without doing anything twice.
     *
     * @return whether nothing was sent
     */
    public boolean nothingWasSent() {
        return nothingWasSent;
    }

    /**
     * Whether the connection is what failed (and connecting again may help).
     *
     * @return whether the connection failed
     */
    public boolean isConnectionFailure() {
        return connectionFailure;
    }

    /**
     * Whether the library refused the request because something it uses does
     * not exist in the version of KMIP the connection speaks.
     *
     * @return whether it is not in the version
     */
    public boolean isNotInVersion() {
        return notInVersion;
    }

    /**
     * The start of an answer that arrived whole and could not be read
     * ({@link ErrorKind#INVALID_RESPONSE}: TTLV that is not valid, JSON or
     * XML that is not KMIP), exactly as the server sent it. Only if the call
     * was told to keep it ({@link ClientOptions#keepUnreadAnswer},
     * {@link Call#keepUnreadAnswer}, {@link Batch#keepUnreadAnswer}); empty
     * otherwise, and in an exception that was serialized.
     *
     * <p>It can hold secrets (keys, passwords, plaintext): for diagnosing a
     * server, never for a log others read. The message, the hint and
     * {@link #toString()} never show it.
     *
     * @return the answer, or empty
     */
    public Optional<UnreadAnswer> unreadAnswer() {
        return Optional.ofNullable(unreadAnswer);
    }

    /** The kind and the message, and the hint if there is one; never the answer that could not be read. */
    @Override
    public String toString() {
        String text = "KmipException[" + kind + "]: " + getMessage();
        return hint == null ? text : text + " (hint: " + hint + ")";
    }
}
