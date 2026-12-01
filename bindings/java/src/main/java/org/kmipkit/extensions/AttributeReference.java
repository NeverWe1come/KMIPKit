package org.kmipkit.extensions;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import org.kmipkit.InvalidInputException;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvCodec;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvItemType;
import org.kmipkit.ttlv.TtlvItemView;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvStructureView;
import org.kmipkit.ttlv.TtlvValueView;

/** Lossless KMIP §5.5 Attribute Reference in raw tag or exact name form. */
public final class AttributeReference {
    static final int KIND_TAG = 1;
    static final int KIND_NAME = 2;
    private static final int TAG_ATTRIBUTE_REFERENCE = 0x0042_013B;
    private static final int TAG_ATTRIBUTE_NAME = 0x0042_000A;
    private static final int TAG_VENDOR_IDENTIFICATION = 0x0042_009D;

    private final int kind;
    private final long tagValue;
    private final String vendorIdentification;
    private final String attributeName;

    private AttributeReference(
            int kind, long tagValue, String vendorIdentification, String attributeName) {
        this.kind = kind;
        this.tagValue = tagValue;
        this.vendorIdentification = vendorIdentification;
        this.attributeName = attributeName;
    }

    /** Creates a tag-form reference while retaining the exact unsigned Enumeration value. */
    public static AttributeReference tag(long rawTag) {
        if (rawTag < 0 || rawTag > 0xffff_ffffL) {
            throw new InvalidInputException("Attribute Reference tag is outside uint32");
        }
        return new AttributeReference(KIND_TAG, rawTag, null, null);
    }

    /** Creates a name-form reference with exact Vendor Identification and Attribute Name text. */
    public static AttributeReference name(String vendorIdentification, String attributeName) {
        Objects.requireNonNull(vendorIdentification, "vendorIdentification");
        Objects.requireNonNull(attributeName, "attributeName");
        byte[] vendorBytes = ExtensionText.encodeUtf8(
                vendorIdentification, UniqueIdentifier.MAX_NATIVE_TEXT_BYTES,
                "Attribute Reference Vendor Identification");
        byte[] nameBytes = ExtensionText.encodeUtf8(
                attributeName, UniqueIdentifier.MAX_NATIVE_TEXT_BYTES,
                "Attribute Reference Attribute Name");
        for (byte value : vendorBytes) {
            int character = Byte.toUnsignedInt(value);
            if (!(character >= 'A' && character <= 'Z'
                    || character >= 'a' && character <= 'z'
                    || character >= '0' && character <= '9'
                    || character == '_' || character == '.')) {
                throw new InvalidInputException("Vendor Identification is invalid");
            }
        }
        return new AttributeReference(KIND_NAME, 0, vendorIdentification, attributeName);
    }

    /** Returns whether this reference uses the raw tag form. */
    boolean isTag() {
        return kind == KIND_TAG;
    }

    /** Returns the raw unsigned tag value when this reference uses tag form. */
    public OptionalLong tagValue() {
        return isTag() ? OptionalLong.of(tagValue) : OptionalLong.empty();
    }

    /**
     * Parses a TTLV Structure (such as Notify Deleted Attribute References) into typed AttributeReference entries.
     */
    public static List<AttributeReference> parseFromStructure(TtlvStructure structure) {
        if (structure == null) {
            return List.of();
        }
        try (TtlvStructureView view = structure.view()) {
            return parseFromStructureView(view);
        }
    }

    /**
     * Parses an encoded TTLV Structure payload (such as the Deleted Attribute References bytes in handleNotify)
     * into typed AttributeReference entries.
     */
    public static List<AttributeReference> parseAttributeReferences(byte[] payloadTtlv) {
        if (payloadTtlv == null || payloadTtlv.length == 0) {
            return List.of();
        }
        try (TtlvItem item = TtlvCodec.decode(payloadTtlv);
                TtlvItemView itemView = item.view();
                TtlvValueView valueView = itemView.value()) {
            if (valueView.itemType() != TtlvItemType.Structure) {
                throw new InvalidInputException("Deleted Attribute References TTLV must be a Structure");
            }
            try (TtlvStructureView structView = valueView.structure()) {
                return parseFromStructureView(structView);
            }
        }
    }

    private static List<AttributeReference> parseFromStructureView(TtlvStructureView view) {
        long count = view.itemCount();
        List<AttributeReference> references = new ArrayList<>();
        for (long i = 0; i < count; i++) {
            try (TtlvItemView itemView = view.itemAt(i);
                    Tag tag = itemView.tag();
                    TtlvValueView val = itemView.value()) {
                if (tag.raw() != TAG_ATTRIBUTE_REFERENCE) {
                    continue;
                }
                TtlvItemType type = val.itemType();
                if (type == TtlvItemType.Enumeration) {
                    references.add(AttributeReference.tag(val.enumeration()));
                } else if (type == TtlvItemType.Structure) {
                    String vendor = null;
                    String attrName = null;
                    try (TtlvStructureView nested = val.structure()) {
                        long nestedCount = nested.itemCount();
                        for (long j = 0; j < nestedCount; j++) {
                            try (TtlvItemView child = nested.itemAt(j);
                                    Tag childTag = child.tag();
                                    TtlvValueView childVal = child.value()) {
                                int raw = childTag.raw();
                                if (raw == TAG_VENDOR_IDENTIFICATION
                                        && childVal.itemType() == TtlvItemType.TextString) {
                                    vendor = new String(childVal.bytes(), StandardCharsets.UTF_8);
                                } else if (raw == TAG_ATTRIBUTE_NAME
                                        && childVal.itemType() == TtlvItemType.TextString) {
                                    attrName = new String(childVal.bytes(), StandardCharsets.UTF_8);
                                }
                            }
                        }
                    }
                    if (vendor == null || attrName == null) {
                        throw new InvalidInputException("Attribute Reference Structure is incomplete");
                    }
                    references.add(AttributeReference.name(vendor, attrName));
                } else {
                    throw new InvalidInputException("Attribute Reference must be Enumeration or Structure");
                }
            }
        }
        return List.copyOf(references);
    }

    /** Returns the exact Vendor Identification for name-form references. */
    public Optional<String> vendorIdentification() {
        return Optional.ofNullable(vendorIdentification);
    }

    /** Returns the exact Attribute Name for name-form references. */
    public Optional<String> attributeName() {
        return Optional.ofNullable(attributeName);
    }

    int nativeKind() {
        return kind;
    }

    long nativeTagValue() {
        return tagValue;
    }

    byte[] nativeVendorIdentification() {
        return vendorIdentification == null ? null : ExtensionText.encodeUtf8(
                vendorIdentification, UniqueIdentifier.MAX_NATIVE_TEXT_BYTES,
                "Attribute Reference Vendor Identification");
    }

    byte[] nativeAttributeName() {
        return attributeName == null ? null : ExtensionText.encodeUtf8(
                attributeName, UniqueIdentifier.MAX_NATIVE_TEXT_BYTES,
                "Attribute Reference Attribute Name");
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) return true;
        if (!(other instanceof AttributeReference reference)) return false;
        return kind == reference.kind
                && tagValue == reference.tagValue
                && Objects.equals(vendorIdentification, reference.vendorIdentification)
                && Objects.equals(attributeName, reference.attributeName);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, tagValue, vendorIdentification, attributeName);
    }

    @Override
    public String toString() {
        if (isTag()) {
            return "AttributeReference[tag=0x" + Long.toHexString(tagValue) + "]";
        }
        return "AttributeReference[name=" + vendorIdentification + ":" + attributeName + "]";
    }
}
