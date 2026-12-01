package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvItem;

/** Fluent typed Modify Attribute ({@code 0x0E}) request builder. */
public final class ModifyAttributeBuilder extends TypedOperationBuilder<ModifyAttributeBuilder> {
    private UniqueIdentifier uniqueIdentifier;
    private TtlvItem currentAttribute;
    private TtlvItem newAttribute;

    ModifyAttributeBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected ModifyAttributeBuilder self() {
        return this;
    }

    public ModifyAttributeBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        this.uniqueIdentifier = value;
        return this;
    }

    public ModifyAttributeBuilder currentAttribute(TtlvItem item) {
        ensureOpen();
        TtlvItem copy = item == null ? null : item.copy();
        discard(this.currentAttribute);
        this.currentAttribute = copy == null ? null : own(copy);
        return this;
    }

    public ModifyAttributeBuilder newAttribute(TtlvItem item) {
        ensureOpen();
        TtlvItem copy = item == null ? null : item.copy();
        discard(this.newAttribute);
        this.newAttribute = copy == null ? null : own(copy);
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        if (newAttribute == null) {
            throw new InvalidInputException("new attribute is required");
        }
        return validated(ClientBatchItem.modifyAttribute(
                uniqueIdentifier, currentAttribute, newAttribute));
    }
}
