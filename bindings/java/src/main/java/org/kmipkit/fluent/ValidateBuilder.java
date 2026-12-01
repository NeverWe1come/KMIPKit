package org.kmipkit.fluent;

import java.util.ArrayList;
import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Validate ({@code 0x17}) request builder. */
public final class ValidateBuilder extends TypedOperationBuilder<ValidateBuilder> {
    private final List<TtlvStructure> certificates = new ArrayList<>();
    private final List<UniqueIdentifier> uniqueIdentifiers = new ArrayList<>();
    private Long validityDate;
    private final List<TtlvItem> payloadExtensions = new ArrayList<>();

    ValidateBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected ValidateBuilder self() {
        return this;
    }

    public ValidateBuilder certificate(TtlvStructure value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("certificate is null");
        certificates.add(own(value.copy()));
        return this;
    }

    public ValidateBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("unique identifier is null");
        uniqueIdentifiers.add(value);
        return this;
    }

    public ValidateBuilder validityDate(long unixSeconds) {
        ensureOpen();
        this.validityDate = unixSeconds;
        return this;
    }

    public ValidateBuilder extension(TtlvItem item) {
        ensureOpen();
        if (item == null) throw new InvalidInputException("extension item is null");
        payloadExtensions.add(own(item.copy()));
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        if (payloadExtensions.isEmpty()) {
            return validated(ClientBatchItem.validate(certificates, uniqueIdentifiers, validityDate));
        }
        return validated(ClientBatchItem.validate(
                certificates, uniqueIdentifiers, validityDate, payloadExtensions));
    }
}
