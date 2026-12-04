package org.kmipkit.fluent;

import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

final class FluentPayloadFields {
    private FluentPayloadFields() {}

    static TtlvStructure append(TtlvStructure target, int tag, TtlvValue value) {
        CodecLimits limits = CodecLimits.defaults();
        try (RawTag raw = RawTag.fromRaw(tag); Tag checked = raw.checked();
             TtlvItem item = TtlvItem.create(checked, value, limits)) {
            return TtlvStructure.withItem(target, item, limits);
        }
    }

    static TtlvStructure appendStructure(TtlvStructure target, int tag, TtlvStructure value) {
        try (TtlvValue field = TtlvValue.structure(value, CodecLimits.defaults())) {
            return append(target, tag, field);
        }
    }

    static TtlvStructure appendEnums(TtlvStructure target, int group, int field, long[] codes) {
        return appendList(target, group, field, java.util.Arrays.stream(codes).boxed().toList(),
                TtlvValue::Enumeration);
    }

    static TtlvStructure appendGroups(TtlvStructure target, java.util.List<String> groups) {
        return appendGroupsAndLinks(target, groups, java.util.List.of());
    }

    static TtlvStructure appendGroupsAndLinks(
            TtlvStructure target,
            java.util.List<String> groups,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> groupLinks) {
        if (groups.isEmpty() && groupLinks.isEmpty()) {
            return target;
        }
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure list = TtlvStructure.create();
        try {
            for (String name : groups) {
                try (TtlvValue value = TtlvValue.TextString(
                        name.getBytes(java.nio.charset.StandardCharsets.UTF_8), limits)) {
                    list = append(list, 0x420056, value);
                }
            }
            for (org.kmipkit.extensions.UniqueIdentifier link : groupLinks) {
                if (link == null) {
                    throw new org.kmipkit.InvalidInputException("Group Link must not be null");
                }
                TtlvValue encoded = switch (link.kind()) {
                    case REFERENCE -> TtlvValue.Reference(link.text(), limits);
                    case NAME_REFERENCE -> TtlvValue.NameReference(link.text(), limits);
                    default -> throw new org.kmipkit.InvalidInputException(
                            "KMIP 3.0 Group Link requires Reference or NameReference");
                };
                try (encoded) {
                    list = append(list, 0x4201B3, encoded);
                }
            }
            return appendStructure(target, 0x420166, list);
        } finally {
            list.close();
        }
    }

    static TtlvStructure appendObjects(
            TtlvStructure target, java.util.List<org.kmipkit.extensions.UniqueIdentifier> objects) {
        return appendList(target, 0x42014E, 0x420094, objects, identifier -> switch (identifier.kind()) {
            case TEXT_STRING -> TtlvValue.TextString(identifier.text().getBytes(java.nio.charset.StandardCharsets.UTF_8), CodecLimits.defaults());
            case IDENTIFIER -> TtlvValue.Identifier(identifier.text(), CodecLimits.defaults());
            case REFERENCE -> TtlvValue.Reference(identifier.text(), CodecLimits.defaults());
            case NAME_REFERENCE -> TtlvValue.NameReference(identifier.text(), CodecLimits.defaults());
            case INTEGER -> TtlvValue.Integer((int) identifier.number());
            case ENUMERATION -> TtlvValue.Enumeration(identifier.number());
        });
    }

    private static <T> TtlvStructure appendList(TtlvStructure target, int group, int field,
            java.util.List<T> values, java.util.function.Function<T, TtlvValue> convert) {
        if (values.isEmpty()) return target;
        TtlvStructure list = TtlvStructure.create();
        try {
            for (T source : values) {
                try (TtlvValue value = convert.apply(source)) {
                    list = append(list, field, value);
                }
            }
            return appendStructure(target, group, list);
        } finally {
            list.close();
        }
    }
}
