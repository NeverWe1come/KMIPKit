package org.kmipkit.fluent;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Internal TTLV structure assembly helpers with leak-safe cleanup and zeroization. */
final class FluentTtlvSupport {
    private FluentTtlvSupport() {}

    static TtlvStructure appendTextString(
            TtlvStructure structure, int rawTag, String text, CodecLimits limits) {
        if (text == null) {
            structure.close();
            throw new InvalidInputException("text field cannot be null");
        }
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        try {
            return appendValue(structure, rawTag, TtlvValue.TextString(bytes, limits), limits);
        } catch (RuntimeException error) {
            structure.close();
            throw error;
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    static TtlvStructure appendByteString(
            TtlvStructure structure, int rawTag, byte[] bytes, CodecLimits limits) {
        if (bytes == null) {
            structure.close();
            throw new InvalidInputException("byte field cannot be null");
        }
        return appendValue(structure, rawTag, TtlvValue.ByteString(bytes, limits), limits);
    }

    static TtlvStructure appendStructureCopy(
            TtlvStructure structure, int rawTag, TtlvStructure child, CodecLimits limits) {
        if (child == null) {
            structure.close();
            throw new InvalidInputException("child structure cannot be null");
        }
        try (TtlvStructure copy = child.copy()) {
            return appendValue(structure, rawTag, TtlvValue.structure(copy, limits), limits);
        } catch (RuntimeException error) {
            structure.close();
            throw error;
        }
    }

    static TtlvStructure appendUniqueIdentifierValue(
            TtlvStructure structure, int rawTag, UniqueIdentifier identifier, CodecLimits limits) {
        if (identifier == null) {
            structure.close();
            throw new InvalidInputException("unique identifier cannot be null");
        }
        TtlvValue value;
        try {
            value = switch (identifier.kind()) {
                case TEXT_STRING -> {
                    byte[] bytes = identifier.text().getBytes(StandardCharsets.UTF_8);
                    try {
                        yield TtlvValue.TextString(bytes, limits);
                    } finally {
                        Arrays.fill(bytes, (byte) 0);
                    }
                }
                case ENUMERATION -> TtlvValue.Enumeration(identifier.number());
                case INTEGER -> TtlvValue.Integer(Math.toIntExact(identifier.number()));
                case IDENTIFIER -> {
                    byte[] bytes = identifier.text().getBytes(StandardCharsets.UTF_8);
                    try {
                        yield TtlvValue.Identifier(bytes, limits);
                    } finally {
                        Arrays.fill(bytes, (byte) 0);
                    }
                }
                case REFERENCE -> {
                    byte[] bytes = identifier.text().getBytes(StandardCharsets.UTF_8);
                    try {
                        yield TtlvValue.Reference(bytes, limits);
                    } finally {
                        Arrays.fill(bytes, (byte) 0);
                    }
                }
                case NAME_REFERENCE -> {
                    byte[] bytes = identifier.text().getBytes(StandardCharsets.UTF_8);
                    try {
                        yield TtlvValue.NameReference(bytes, limits);
                    } finally {
                        Arrays.fill(bytes, (byte) 0);
                    }
                }
            };
        } catch (RuntimeException error) {
            structure.close();
            throw error;
        }
        return appendValue(structure, rawTag, value, limits);
    }

    static TtlvStructure appendValue(
            TtlvStructure structure, int rawTag, TtlvValue value, CodecLimits limits) {
        TtlvItem item = null;
        try (RawTag raw = RawTag.fromRaw(rawTag); Tag tag = raw.checked()) {
            item = TtlvItem.create(tag, value, limits);
            TtlvStructure updated = TtlvStructure.withItem(structure, item, limits);
            item = null;
            return updated;
        } catch (RuntimeException error) {
            value.close();
            if (item != null) {
                item.close();
            }
            structure.close();
            throw error;
        }
    }
}
