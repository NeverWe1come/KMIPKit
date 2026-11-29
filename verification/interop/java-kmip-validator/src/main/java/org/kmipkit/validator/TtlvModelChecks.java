package org.kmipkit.validator;

import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvCodec;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Exercises public generic TTLV constructors and views without sending a message. */
public final class TtlvModelChecks {
    private static final CodecLimits LIMITS = CodecLimits.defaults();

    private TtlvModelChecks() { }

    /** Constructs and reads one raw-preserving enumeration, including an unassigned value. */
    public static long constructAndReadEnumeration(long value) {
        try (RawTag rawTag = RawTag.fromRaw(0x420001);
                Tag tag = rawTag.checked();
                TtlvValue ttlvValue = TtlvValue.Enumeration(value);
                TtlvItem item = TtlvItem.create(tag, ttlvValue, LIMITS);
                var itemView = item.view();
                var valueView = itemView.value()) {
            return valueView.enumeration();
        }
    }

    /** Constructs and reads an integer used as a KMIP bitmask, preserving unknown bits. */
    public static int constructAndReadIntegerMask(int value) {
        try (RawTag rawTag = RawTag.fromRaw(0x420002);
                Tag tag = rawTag.checked();
                TtlvValue ttlvValue = TtlvValue.Integer(value);
                TtlvItem item = TtlvItem.create(tag, ttlvValue, LIMITS);
                var itemView = item.view();
                var valueView = itemView.value()) {
            return valueView.integer();
        }
    }

    /** Decodes one deterministic TTLV Enumeration while preserving its unsigned raw value. */
    public static long decodeEnumeration(long value) {
        try (TtlvItem item = TtlvCodec.decode(wireScalar(0x420001, 0x05, (int) value));
                var itemView = item.view(); var valueView = itemView.value()) {
            return valueView.enumeration();
        }
    }

    /** Decodes one deterministic TTLV Integer bitmask while preserving all raw bits. */
    public static int decodeIntegerMask(int value) {
        try (TtlvItem item = TtlvCodec.decode(wireScalar(0x420002, 0x02, value));
                var itemView = item.view(); var valueView = itemView.value()) {
            return valueView.integer();
        }
    }

    /** Builds a generic structure and verifies that item insertion order is preserved. */
    public static int[] constructAndReadTagOrder() {
        TtlvStructure structure = TtlvStructure.create();
        structure = appendEnumeration(structure, 0x420001, 0xf0000001L);
        structure = appendEnumeration(structure, 0x420002, 0x80000002L);
        TtlvStructure ordered = structure;
        try (ordered; var view = ordered.view();
                var first = view.itemAt(0); var firstTag = first.tag();
                var second = view.itemAt(1); var secondTag = second.tag()) {
            return new int[] {firstTag.raw(), secondTag.raw()};
        }
    }

    static boolean supports(CatalogLoader.CatalogCase testCase) {
        var requires = testCase.requires();
        return (requires.hasNonNull("enum_type") || requires.hasNonNull("bitmask_type")
                || (("tag".equals(requires.path("target_kind").asText())
                    || "tag_range".equals(requires.path("target_kind").asText()))
                    && requires.hasNonNull("wire_value") && requires.hasNonNull("allocation")))
                && !requires.has("exhaustive_bitmask_combinations");
    }

    /** Executes the generic value-preservation check associated with one local catalog case. */
    public static ModelCheck verifyLocalCase(CatalogLoader.CatalogCase testCase) {
        var requirements = testCase.requires();
        String targetKind = requirements.path("target_kind").asText();
        if ("tag".equals(targetKind) || "tag_range".equals(targetKind)) {
            String wireValue = requirements.path("wire_value").asText();
            int[] rawValues;
            if ("tag".equals(targetKind)) {
                if (!wireValue.matches("(?i)(?:0x)?[0-9a-f]{6}")) {
                    return new ModelCheck(false, "catalog tag is not a six-digit hexadecimal value");
                }
                rawValues = new int[] {Integer.parseInt(wireValue.replaceFirst("(?i)^0x", ""), 16)};
            } else {
                var matcher = java.util.regex.Pattern.compile(
                        "(?i)^\\s*([0-9a-fx]+)\\s*[-–—]\\s*([0-9a-fx]+)\\s*$")
                        .matcher(wireValue);
                if (!matcher.matches()) {
                    return new ModelCheck(false, "catalog tag range is not a recognized hexadecimal range");
                }
                rawValues = new int[] {
                    rangeEndpoint(matcher.group(1), false), rangeEndpoint(matcher.group(2), true)
                };
            }
            boolean shouldBeChecked = requirements.path("allocation").asText().equals("assigned")
                    || requirements.path("allocation").asText().equals("extension");
            for (int raw : rawValues) {
                try (RawTag rawTag = RawTag.fromRaw(raw)) {
                    if (rawTag.raw() != raw) {
                        return new ModelCheck(false, "raw TTLV tag did not preserve its value");
                    }
                    try (Tag tag = rawTag.checked()) {
                        if (!shouldBeChecked || tag.raw() != raw) {
                            return new ModelCheck(false, "checked TTLV tag did not match allocation");
                        }
                    } catch (RuntimeException rejected) {
                        if (shouldBeChecked) return new ModelCheck(false, "assigned checked TTLV tag was rejected");
                    }
                }
            }
            return new ModelCheck(true, "raw and checked TTLV tag construction");
        }
        if (requirements.hasNonNull("enum_type")) {
            long constructed = constructAndReadEnumeration(0xf0000001L);
            long decoded = decodeEnumeration(0xf0000001L);
            return new ModelCheck(constructed == decoded, "generic enumeration construction and decoding");
        }
        if (requirements.hasNonNull("bitmask_type")) {
            int constructed = constructAndReadIntegerMask(0x80000001);
            int decoded = decodeIntegerMask(0x80000001);
            return new ModelCheck(constructed == decoded, "generic integer mask construction and decoding");
        }
        return new ModelCheck(false, "local model case has no supported generic value type");
    }

    private static int rangeEndpoint(String value, boolean upperBound) {
        String endpoint = value.replaceAll("(?i)x", upperBound ? "F" : "0");
        if (endpoint.length() > 8) throw new IllegalArgumentException("tag range endpoint is too long");
        return (int) Long.parseLong(endpoint, 16);
    }

    private static TtlvStructure appendEnumeration(TtlvStructure structure, int tagValue, long value) {
        try (RawTag rawTag = RawTag.fromRaw(tagValue);
                Tag tag = rawTag.checked();
                TtlvValue ttlvValue = TtlvValue.Enumeration(value)) {
            return TtlvStructure.withItem(structure, TtlvItem.create(tag, ttlvValue, LIMITS), LIMITS);
        }
    }

    private static byte[] wireScalar(int tag, int type, int value) {
        return java.nio.ByteBuffer.allocate(16)
                .put((byte) (tag >>> 16)).put((byte) (tag >>> 8)).put((byte) tag)
                .put((byte) type).putInt(4).putInt(value).putInt(0).array();
    }

    public record ModelCheck(boolean passed, String diagnostic) { }
}
