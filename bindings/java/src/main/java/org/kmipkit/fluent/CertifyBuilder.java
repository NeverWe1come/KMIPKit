package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ProtectionStorageMasks;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Certify ({@code 0x06}) request builder. */
public final class CertifyBuilder extends TypedOperationBuilder<CertifyBuilder> {
    private UniqueIdentifier uniqueIdentifier;
    private Long certificateRequestType;
    private byte[] certificateRequestValue;
    private TtlvStructure attributes;
    private TtlvStructure protectionStorageMasks;

    CertifyBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected CertifyBuilder self() {
        return this;
    }

    public CertifyBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        this.uniqueIdentifier = value;
        return this;
    }

    public CertifyBuilder certificateRequestType(long value) {
        ensureOpen();
        this.certificateRequestType = unsigned32(value, "Certificate Request Type");
        return this;
    }

    public CertifyBuilder certificateRequestValue(byte[] value) {
        ensureOpen();
        if (this.certificateRequestValue != null) {
            Arrays.fill(this.certificateRequestValue, (byte) 0);
        }
        this.certificateRequestValue = value == null ? null : Arrays.copyOf(value, value.length);
        return this;
    }

    public CertifyBuilder attributes(TtlvStructure value) {
        this.attributes = replace(this.attributes, value);
        return this;
    }

    public CertifyBuilder attributeSet(AttributeSet value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("attribute set is null");
        try (TtlvStructure structure = value.asItems()) {
            return attributes(structure);
        }
    }

    public CertifyBuilder protectionStorageMasks(TtlvStructure value) {
        this.protectionStorageMasks = replace(this.protectionStorageMasks, value);
        return this;
    }

    public CertifyBuilder protectionStorageMasks(ProtectionStorageMasks value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("protection storage masks is null");
        try (TtlvStructure structure = value.toTtlv()) {
            return protectionStorageMasks(structure);
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.certify(
                uniqueIdentifier,
                certificateRequestType,
                certificateRequestValue,
                attributes,
                protectionStorageMasks));
    }

    @Override
    public void close() {
        if (certificateRequestValue != null) {
            Arrays.fill(certificateRequestValue, (byte) 0);
            certificateRequestValue = null;
        }
        super.close();
    }
}
