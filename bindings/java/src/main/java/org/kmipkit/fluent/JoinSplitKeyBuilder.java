package org.kmipkit.fluent;

import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ProtectionStorageMasks;
import org.kmipkit.extensions.SplitKeyReference;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Join Split Key ({@code 0x29}) request builder. */
public final class JoinSplitKeyBuilder extends TypedOperationBuilder<JoinSplitKeyBuilder> {
    private final long objectType;
    private final List<SplitKeyReference> references;
    private Long secretDataType;
    private TtlvStructure attributes;
    private TtlvStructure protectionStorageMasks;

    JoinSplitKeyBuilder(KmipClient client, long objectType, List<SplitKeyReference> references) {
        super(client);
        if (references == null) {
            throw new InvalidInputException("split key references are null");
        }
        this.objectType = unsigned32(objectType, "Object Type");
        this.references = List.copyOf(references);
    }

    @Override
    protected JoinSplitKeyBuilder self() {
        return this;
    }

    public JoinSplitKeyBuilder secretDataType(long value) {
        ensureOpen();
        this.secretDataType = unsigned32(value, "Secret Data Type");
        return this;
    }

    public JoinSplitKeyBuilder attributes(TtlvStructure value) {
        this.attributes = replace(this.attributes, value);
        return this;
    }

    public JoinSplitKeyBuilder attributeSet(AttributeSet value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("attribute set is null");
        try (TtlvStructure structure = value.asItems()) {
            return attributes(structure);
        }
    }

    public JoinSplitKeyBuilder protectionStorageMasks(TtlvStructure value) {
        this.protectionStorageMasks = replace(this.protectionStorageMasks, value);
        return this;
    }

    public JoinSplitKeyBuilder protectionStorageMasks(ProtectionStorageMasks value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("protection storage masks is null");
        try (TtlvStructure structure = value.toTtlv()) {
            return protectionStorageMasks(structure);
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.joinSplitKey(
                objectType, references, secretDataType, attributes, protectionStorageMasks));
    }
}
