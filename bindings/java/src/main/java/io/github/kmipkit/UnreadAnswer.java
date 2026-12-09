package io.github.kmipkit;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * The start of an answer that arrived whole and could not be read (TTLV
 * that is not valid, JSON or XML that is not KMIP), as the server sent it:
 * what {@link KmipException#unreadAnswer()} gives when the call was told to
 * keep it ({@link ClientOptions#keepUnreadAnswer}, {@link Call#keepUnreadAnswer},
 * {@link Batch#keepUnreadAnswer}, {@link Settings#keepUnreadAnswer}).
 *
 * <pre>{@code
 * try {
 *     client.send(request, new Call().keepUnreadAnswer(4096));
 * } catch (KmipException e) {
 *     e.unreadAnswer().ifPresent(answer -> System.err.println(answer.text()));
 * }
 * }</pre>
 *
 * <p>The answer can hold secrets (keys, passwords, plaintext): it is for
 * diagnosing a server, never for a log others read. Nothing else shows it:
 * not the message, the hint or {@code toString()} of the exception, not a
 * trace event, and not {@link #toString()}, which gives only its encoding
 * and sizes. {@link #bytes()} is its own array, and {@link #erase()} fills
 * it and the text with zeros; a {@code String} that {@link #text()}
 * returned cannot be erased.
 */
public final class UnreadAnswer {
    /**
     * The most bytes an error keeps, 1 MiB ({@code KMIP_UNREAD_ANSWER_MAX}):
     * a larger limit keeps this many.
     */
    public static final int MAX = Abi.UNREAD_ANSWER_MAX;

    private final Encoding encoding;
    private final byte[] bytes;
    private final long length;
    /** {@link #text()} in UTF-8, so that {@link #erase()} can fill it with zeros. */
    private final byte[] text;

    UnreadAnswer(Encoding encoding, byte[] bytes, long length, byte[] text) {
        this.encoding = encoding;
        this.bytes = bytes;
        this.length = length;
        this.text = text;
    }

    /**
     * The encoding the answer arrived in.
     *
     * @return the encoding
     */
    public Encoding encoding() {
        return encoding;
    }

    /**
     * The start of the answer that was kept, exactly as it arrived. It is
     * this object's own array, not a copy: filling it with zeros erases what
     * the exception holds.
     *
     * @return the bytes kept
     */
    public byte[] bytes() {
        return bytes;
    }

    /**
     * The length of the whole answer, of which {@link #bytes()} is the
     * start.
     *
     * @return the length, in bytes
     */
    public long length() {
        return length;
    }

    /**
     * Whether only the start of the answer was kept: fewer bytes than its
     * {@link #length()}.
     *
     * @return whether it was cut
     */
    public boolean isTruncated() {
        return bytes.length < length;
    }

    /**
     * The answer as text for a person: JSON and XML as they are (what is not
     * UTF-8 as U+FFFD), TTLV in upper-case hexadecimal ({@code 42007B01...}),
     * and, if only its start was kept, a last line
     * {@code [truncated: 12 of 93 bytes kept]}. It can hold secrets as the
     * bytes do, and a {@code String} cannot be erased.
     *
     * @return the text
     */
    public String text() {
        return new String(text, StandardCharsets.UTF_8);
    }

    /**
     * Fills the bytes and the text this object holds with zeros. A
     * {@code String} {@link #text()} returned before is not erased.
     */
    public void erase() {
        Arrays.fill(bytes, (byte) 0);
        Arrays.fill(text, (byte) 0);
    }

    /**
     * The encoding and the sizes, never the bytes:
     * {@code UnreadAnswer[encoding=JSON, length=93, kept=9, bytes=<redacted>]}.
     */
    @Override
    public String toString() {
        return "UnreadAnswer[encoding=" + encoding + ", length=" + length + ", kept=" + bytes.length
            + ", bytes=<redacted>]";
    }
}
