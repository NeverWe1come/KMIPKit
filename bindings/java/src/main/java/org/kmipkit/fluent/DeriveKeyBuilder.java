package org.kmipkit.fluent;

import java.util.ArrayList;
import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Derive Key ({@code 0x05}) request builder. */
public final class DeriveKeyBuilder extends TypedOperationBuilder<DeriveKeyBuilder> {
    private Long objectType;
    private final List<UniqueIdentifier> uniqueIdentifiers = new ArrayList<>();
    private Long derivationMethod;
    private TtlvStructure derivationParameters;
    private TtlvStructure attributes;

    DeriveKeyBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected DeriveKeyBuilder self() {
        return this;
    }

    public DeriveKeyBuilder objectType(long value) {
        ensureOpen();
        this.objectType = unsigned32(value, "Object Type");
        return this;
    }

    public DeriveKeyBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("unique identifier is null");
        this.uniqueIdentifiers.add(value);
        return this;
    }

    public DeriveKeyBuilder derivationMethod(long value) {
        ensureOpen();
        this.derivationMethod = unsigned32(value, "Derivation Method");
        return this;
    }

    public DeriveKeyBuilder derivationParameters(TtlvStructure value) {
        this.derivationParameters = replace(this.derivationParameters, value);
        return this;
    }

    public DeriveKeyBuilder attributes(TtlvStructure value) {
        this.attributes = replace(this.attributes, value);
        return this;
    }

    public DeriveKeyBuilder attributeSet(AttributeSet value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("attribute set is null");
        try (TtlvStructure structure = value.asItems()) {
            return attributes(structure);
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        if (objectType == null || derivationMethod == null || derivationParameters == null || attributes == null) {
            throw new InvalidInputException("derive key required fields are missing");
        }
        return validated(ClientBatchItem.deriveKey(
                objectType, uniqueIdentifiers, derivationMethod, derivationParameters, attributes));
    }
}
