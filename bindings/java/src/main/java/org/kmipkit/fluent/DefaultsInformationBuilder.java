package org.kmipkit.fluent;

import java.util.Arrays;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.ttlv.TtlvStructure;

/** Typed fluent builder for KMIP 3.0 Defaults Information payloads. */
public final class DefaultsInformationBuilder implements AutoCloseable {
    private final NativeHandle handle;

    private DefaultsInformationBuilder() {
        NativeFluentRegistry.ensureLoaded();
        handle = NativeHandle.owned(
                NativeFluentRegistry.defaultsInformationBuilderCreate(),
                org.kmipkit.NativeExtensionRegistry.DEFAULTS_INFORMATION_BUILDER);
    }

    /** Creates an empty Defaults Information builder. */
    public static DefaultsInformationBuilder create() {
        return new DefaultsInformationBuilder();
    }

    /** Appends an Object Defaults entry with a single Object Type and Attributes. */
    public DefaultsInformationBuilder objectDefaults(long objectType, AttributeSet attributes) {
        return addObjectDefaults(new long[] {objectType}, true, attributes, null);
    }

    /** Appends an Object Defaults entry with a single Object Type, Attributes, and Group Links. */
    public DefaultsInformationBuilder objectDefaults(
            long objectType,
            AttributeSet attributes,
            @Nullable List<UniqueIdentifier> objectGroupLinks) {
        return addObjectDefaults(new long[] {objectType}, true, attributes, objectGroupLinks);
    }

    /** Appends an Object Defaults entry with one or more Object Types (array-wrapped), Attributes, and Group Links. */
    public DefaultsInformationBuilder objectDefaults(
            long[] objectTypes,
            AttributeSet attributes,
            @Nullable List<UniqueIdentifier> objectGroupLinks) {
        if (objectTypes == null) {
            throw new InvalidInputException("object types array cannot be null");
        }
        return addObjectDefaults(objectTypes, false, attributes, objectGroupLinks);
    }

    private DefaultsInformationBuilder addObjectDefaults(
            long[] objectTypes,
            boolean singleObjectType,
            AttributeSet attributes,
            @Nullable List<UniqueIdentifier> objectGroupLinks) {
        if (attributes == null) {
            throw new InvalidInputException("Object Defaults attributes cannot be null");
        }
        for (long objectType : objectTypes) {
            if (objectType < 0 || objectType > 0xffff_ffffL) {
                throw new InvalidInputException("Object Type is outside uint32");
            }
        }
        int linkCount = objectGroupLinks == null ? 0 : objectGroupLinks.size();
        int[] linkKinds = objectGroupLinks == null ? null : new int[linkCount];
        byte[][] linkTexts = objectGroupLinks == null ? null : new byte[linkCount][];
        long[] linkNumbers = objectGroupLinks == null ? null : new long[linkCount];
        try {
            if (objectGroupLinks != null) {
                for (int i = 0; i < linkCount; i++) {
                    UniqueIdentifier link = objectGroupLinks.get(i);
                    if (link == null) {
                        throw new InvalidInputException("object group link entry cannot be null");
                    }
                    linkKinds[i] = link.nativeKind();
                    linkTexts[i] = link.nativeText();
                    linkNumbers[i] = link.nativeNumber();
                }
            }
            NativeHandle.withValues(
                    new NativeHandle[] {handle, attributes.nativeHandleOwner()},
                    values -> {
                        NativeFluentRegistry.defaultsInformationBuilderAddObjectDefaults(
                                values[0], objectTypes, singleObjectType, values[1],
                                linkKinds, linkTexts, linkNumbers);
                        return null;
                    });
        } finally {
            if (linkTexts != null) {
                for (byte[] text : linkTexts) {
                    if (text != null) {
                        Arrays.fill(text, (byte) 0);
                    }
                }
            }
        }
        return this;
    }

    /** Materializes an owned Defaults Information TTLV structure. */
    public TtlvStructure build() {
        long raw = handle.withValue(NativeFluentRegistry::defaultsInformationBuilderBuild);
        return TtlvStructure.fromNative(raw, null);
    }

    @Override
    public void close() {
        handle.close();
    }
}
