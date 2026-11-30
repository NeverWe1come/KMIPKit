package org.kmipkit.extensions;

import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.util.Objects;

import org.kmipkit.InvalidInputException;

/** Exact KMIP Unique Identifier wire value, including its TTLV type. */
public final class UniqueIdentifier {
    static final int MAX_NATIVE_TEXT_BYTES = 16 * 1024 * 1024;

    /** The Unique Identifier Enumeration value {@code ID Placeholder}. */
    public static final long ID_PLACEHOLDER = 0x00000001L;

    public enum Kind {
        TEXT_STRING(1),
        ENUMERATION(2),
        INTEGER(3),
        IDENTIFIER(4),
        REFERENCE(5),
        NAME_REFERENCE(6);

        private final int raw;

        Kind(int raw) {
            this.raw = raw;
        }

        int raw() {
            return raw;
        }

        static Kind fromRaw(long raw) {
            for (Kind kind : values()) {
                if (kind.raw == raw) {
                    return kind;
                }
            }
            throw new InvalidInputException("native Unique Identifier kind is invalid");
        }
    }

    private final Kind kind;
    private final String text;
    private final long number;

    private UniqueIdentifier(Kind kind, String text, long number) {
        this.kind = kind;
        this.text = text;
        this.number = number;
    }

    public static UniqueIdentifier textString(String value) {
        Objects.requireNonNull(value, "value");
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
            throw new InvalidInputException("Unique Identifier is not valid UTF-8 text");
        }
        return new UniqueIdentifier(Kind.TEXT_STRING, value, 0);
    }

    public static UniqueIdentifier enumeration(long value) {
        if (value < 0 || value > 0xffff_ffffL) {
            throw new InvalidInputException("Unique Identifier enumeration is outside uint32");
        }
        return new UniqueIdentifier(Kind.ENUMERATION, null, value);
    }

    public static UniqueIdentifier integer(int value) {
        return new UniqueIdentifier(Kind.INTEGER, null, value);
    }

    public static UniqueIdentifier identifier(String value) {
        return text(Kind.IDENTIFIER, value);
    }

    /** Creates a KMIP 3.0 Reference identifier. */
    public static UniqueIdentifier reference(String value) {
        return text(Kind.REFERENCE, value);
    }

    /** Creates a KMIP 3.0 Name Reference identifier. */
    public static UniqueIdentifier nameReference(String value) {
        return text(Kind.NAME_REFERENCE, value);
    }

    /** Creates the Unique Identifier Enumeration value {@code ID Placeholder}. */
    public static UniqueIdentifier idPlaceholder() {
        return enumeration(ID_PLACEHOLDER);
    }

    private static UniqueIdentifier text(Kind kind, String value) {
        Objects.requireNonNull(value, "value");
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
            throw new InvalidInputException("Unique Identifier is not valid UTF-8 text");
        }
        return new UniqueIdentifier(kind, value, 0);
    }

    /** Returns whether this identifier is encoded as text rather than a number. */
    public boolean isText() {
        return kind == Kind.TEXT_STRING || kind == Kind.IDENTIFIER
                || kind == Kind.REFERENCE || kind == Kind.NAME_REFERENCE;
    }

    /** Returns this identifier's exact KMIP TTLV wire type. */
    public Kind kind() {
        return kind;
    }

    /** Returns the textual value when this identifier uses a text wire type. */
    public String text() {
        if (!isText()) {
            throw new InvalidInputException("Unique Identifier is not encoded as text");
        }
        return text;
    }

    /** Returns the unsigned Enumeration value or signed Integer value. */
    public long number() {
        if (isText()) {
            throw new InvalidInputException("Unique Identifier is encoded as text");
        }
        return number;
    }

    public int nativeKind() {
        return kind.raw();
    }

    public byte[] nativeText() {
        if (!isText()) {
            return null;
        }
        return ExtensionText.encodeUtf8(text, MAX_NATIVE_TEXT_BYTES, "Unique Identifier");
    }

    public long nativeNumber() {
        return number;
    }

    static UniqueIdentifier fromNative(long kind, byte[] text, long enumeration, long integer) {
        Kind valueKind = Kind.fromRaw(kind);
        return switch (valueKind) {
            case TEXT_STRING -> textString(decodeUtf8(text));
            case ENUMERATION -> enumeration(enumeration);
            case INTEGER -> integer(Math.toIntExact(integer));
            case IDENTIFIER -> identifier(decodeUtf8(text));
            case REFERENCE -> reference(decodeUtf8(text));
            case NAME_REFERENCE -> nameReference(decodeUtf8(text));
        };
    }

    private static String decodeUtf8(byte[] bytes) {
        if (bytes == null) {
            throw new InvalidInputException("native Unique Identifier bytes are missing");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException exception) {
            throw new InvalidInputException("native Unique Identifier is not valid UTF-8 text");
        }
    }

    @Override
    public String toString() {
        return "UniqueIdentifier[" + kind + ", redacted]";
    }
}
