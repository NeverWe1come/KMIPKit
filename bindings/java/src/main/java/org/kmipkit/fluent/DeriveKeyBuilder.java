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
    private boolean idPlaceholder;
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
        this.idPlaceholder = false;
        this.uniqueIdentifiers.add(value);
        return this;
    }

    /** Selects the KMIP 3.0 ID Placeholder instead of explicit source Unique Identifiers. */
    public DeriveKeyBuilder withIdPlaceholder() {
        ensureOpen();
        this.uniqueIdentifiers.clear();
        this.idPlaceholder = true;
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

    public DeriveKeyBuilder derivationParameters(DerivationParametersBuilder builder) {
        ensureOpen();
        if (builder == null) throw new InvalidInputException("derivation parameters builder cannot be null");
        try (TtlvStructure built = builder.build()) {
            return derivationParameters(built);
        }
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
        if (objectType == null || derivationMethod == null || derivationParameters == null
                || attributes == null || (!idPlaceholder && uniqueIdentifiers.isEmpty())) {
            throw new InvalidInputException("derive key required fields are missing");
        }
        if (idPlaceholder) {
            return validated(ClientBatchItem.deriveKeyWithIdPlaceholder(
                    objectType, derivationMethod, derivationParameters, attributes));
        }
        return validated(ClientBatchItem.deriveKey(
                objectType, uniqueIdentifiers, derivationMethod, derivationParameters, attributes));
    }
}
