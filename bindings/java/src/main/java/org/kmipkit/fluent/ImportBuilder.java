package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Import ({@code 0x2A}) request builder. */
public final class ImportBuilder extends TypedOperationBuilder<ImportBuilder> {
    private final UniqueIdentifier uniqueIdentifier;
    private final long objectType;
    private final TtlvStructure attributes;
    private final TtlvStructure anyObject;
    private Boolean replaceExisting;
    private Long keyWrapType;

    ImportBuilder(
            KmipClient client,
            UniqueIdentifier uniqueIdentifier,
            long objectType,
            TtlvStructure attributes,
            TtlvStructure anyObject) {
        super(client);
        if (uniqueIdentifier == null || attributes == null || anyObject == null) {
            throw new InvalidInputException("import inputs are null");
        }
        this.uniqueIdentifier = uniqueIdentifier;
        this.objectType = unsigned32(objectType, "Object Type");
        this.attributes = own(attributes.copy());
        this.anyObject = own(anyObject.copy());
    }

    ImportBuilder(
            KmipClient client,
            UniqueIdentifier uniqueIdentifier,
            long objectType,
            AttributeSet attributes,
            TtlvStructure anyObject) {
        super(client);
        if (uniqueIdentifier == null || attributes == null || anyObject == null) {
            throw new InvalidInputException("import inputs are null");
        }
        this.uniqueIdentifier = uniqueIdentifier;
        this.objectType = unsigned32(objectType, "Object Type");
        this.attributes = own(attributes.asItems());
        this.anyObject = own(anyObject.copy());
    }

    @Override
    protected ImportBuilder self() {
        return this;
    }

    public ImportBuilder replaceExisting(boolean value) {
        ensureOpen();
        this.replaceExisting = value;
        return this;
    }

    public ImportBuilder keyWrapType(long value) {
        ensureOpen();
        this.keyWrapType = unsigned32(value, "Key Wrap Type");
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.importObject(
                uniqueIdentifier, objectType, replaceExisting, keyWrapType, attributes, anyObject));
    }
}
