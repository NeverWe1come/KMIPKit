package org.kmipkit.extensions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Typed builder for KMIP Protection Storage Masks ({@code 0x0042_015F}). */
public final class ProtectionStorageMasks {
    private static final int PROTECTION_STORAGE_MASK_TAG = 0x0042_015E;
    private final List<Integer> masks = new ArrayList<>();

    public ProtectionStorageMasks() {}

    public static ProtectionStorageMasks create() {
        return new ProtectionStorageMasks();
    }

    public static ProtectionStorageMasks of(int... masks) {
        ProtectionStorageMasks result = new ProtectionStorageMasks();
        if (masks != null) {
            for (int mask : masks) {
                result.mask(mask);
            }
        }
        return result;
    }

    public ProtectionStorageMasks mask(int value) {
        masks.add(value);
        return this;
    }

    public List<Integer> masks() {
        return Collections.unmodifiableList(masks);
    }

    /** Encodes the masks into a caller-owned TTLV Structure. */
    public TtlvStructure toTtlv() {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure structure = TtlvStructure.create();
        try (Tag tag = RawTag.fromRaw(PROTECTION_STORAGE_MASK_TAG).checked()) {
            for (int mask : masks) {
                TtlvValue val = TtlvValue.Integer(mask);
                try {
                    TtlvItem item = TtlvItem.create(tag, val, limits);
                    structure = TtlvStructure.withItem(structure, item, limits);
                } finally {
                    val.close();
                }
            }
            return structure;
        } catch (RuntimeException | Error error) {
            structure.close();
            throw error;
        }
    }

    /** Parses a TTLV Protection Storage Masks structure. */
    public static ProtectionStorageMasks fromTtlv(TtlvStructure structure) {
        if (structure == null) {
            throw new InvalidInputException("protection storage masks structure is null");
        }
        ProtectionStorageMasks result = new ProtectionStorageMasks();
        try (var view = structure.view()) {
            long count = view.itemCount();
            for (long i = 0; i < count; i++) {
                try (var item = view.itemAt(i);
                        var tag = item.tag()) {
                    int rawTag = tag.raw();
                    if (rawTag >= 0x0054_0000 && rawTag <= 0x0054_FFFF) {
                        continue;
                    }
                    if (rawTag != PROTECTION_STORAGE_MASK_TAG) {
                        throw new InvalidInputException("unexpected tag in Protection Storage Masks");
                    }
                    try (var val = item.value()) {
                        result.mask(val.integer());
                    }
                }
            }
        }
        return result;
    }
}
