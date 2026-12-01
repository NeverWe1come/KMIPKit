package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.AttributeReference;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvValue;

/** Fluent typed Adjust Attribute ({@code 0x30}) request builder. */
public final class AdjustAttributeBuilder extends TypedOperationBuilder<AdjustAttributeBuilder> {
    private UniqueIdentifier uniqueIdentifier;
    private AttributeReference attributeReference;
    private Long adjustmentType;
    private TtlvValue adjustmentValue;

    AdjustAttributeBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected AdjustAttributeBuilder self() {
        return this;
    }

    public AdjustAttributeBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        this.uniqueIdentifier = value;
        return this;
    }

    public AdjustAttributeBuilder attributeReference(AttributeReference value) {
        ensureOpen();
        this.attributeReference = value;
        return this;
    }

    public AdjustAttributeBuilder adjustmentType(long value) {
        ensureOpen();
        this.adjustmentType = unsigned32(value, "Adjustment Type");
        return this;
    }

    public AdjustAttributeBuilder adjustmentValue(TtlvValue value) {
        ensureOpen();
        this.adjustmentValue = value;
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        if (attributeReference == null || adjustmentType == null) {
            throw new InvalidInputException("adjust attribute reference and type are required");
        }
        return validated(ClientBatchItem.adjustAttribute(
                uniqueIdentifier, attributeReference, adjustmentType, adjustmentValue));
    }
}
