package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Export ({@code 0x2B}) request builder. */
public final class ExportBuilder extends TypedOperationBuilder<ExportBuilder> {
    private UniqueIdentifier uniqueIdentifier;
    private Long keyFormatType;
    private Long keyWrapType;
    private Long keyCompressionType;
    private TtlvStructure keyWrappingSpecification;

    ExportBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected ExportBuilder self() {
        return this;
    }

    public ExportBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        this.uniqueIdentifier = value;
        return this;
    }

    public ExportBuilder keyFormatType(long value) {
        ensureOpen();
        this.keyFormatType = unsigned32(value, "Key Format Type");
        return this;
    }

    public ExportBuilder keyWrapType(long value) {
        ensureOpen();
        this.keyWrapType = unsigned32(value, "Key Wrap Type");
        return this;
    }

    public ExportBuilder keyCompressionType(long value) {
        ensureOpen();
        this.keyCompressionType = unsigned32(value, "Key Compression Type");
        return this;
    }

    public ExportBuilder keyWrappingSpecification(TtlvStructure value) {
        this.keyWrappingSpecification = replace(this.keyWrappingSpecification, value);
        return this;
    }

    public ExportBuilder keyWrappingSpecificationBuilder(KeyWrappingSpecificationBuilder builder) {
        ensureOpen();
        if (builder == null) throw new org.kmipkit.InvalidInputException("key wrapping specification builder cannot be null");
        try (TtlvStructure built = builder.build()) {
            return keyWrappingSpecification(built);
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.export(
                uniqueIdentifier,
                keyFormatType,
                keyWrapType,
                keyCompressionType,
                keyWrappingSpecification));
    }
}
