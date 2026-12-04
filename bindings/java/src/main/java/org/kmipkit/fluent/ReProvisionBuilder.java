package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Re-Provision ({@code 0x35}) request builder. */
public final class ReProvisionBuilder extends TypedOperationBuilder<ReProvisionBuilder> {
    private TtlvStructure certificateRequest;
    private TtlvStructure certificate;

    ReProvisionBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected ReProvisionBuilder self() {
        return this;
    }

    public ReProvisionBuilder certificateRequest(TtlvStructure value) {
        this.certificateRequest = replace(this.certificateRequest, value);
        return this;
    }

    public ReProvisionBuilder certificateRequest(long certificateRequestType, byte[] certificateRequestValue) {
        ensureOpen();
        if (certificateRequestType < 0 || certificateRequestType > 0xffff_ffffL) {
            throw new org.kmipkit.InvalidInputException("Certificate Request Type is outside uint32");
        }
        if (certificateRequestValue == null || certificateRequestValue.length == 0) {
            throw new org.kmipkit.InvalidInputException("Certificate Request Value must be non-empty");
        }
        var limits = org.kmipkit.ttlv.CodecLimits.defaults();
        TtlvStructure built = TtlvStructure.create();
        built = FluentTtlvSupport.appendValue(
                built, 0x0042_0019, org.kmipkit.ttlv.TtlvValue.Enumeration(certificateRequestType), limits);
        built = FluentTtlvSupport.appendByteString(built, 0x0042_0140, certificateRequestValue, limits);
        try {
            return certificateRequest(built);
        } finally {
            built.close();
        }
    }

    public ReProvisionBuilder certificate(TtlvStructure value) {
        this.certificate = replace(this.certificate, value);
        return this;
    }

    public ReProvisionBuilder certificate(long certificateType, byte[] certificateValue) {
        ensureOpen();
        if (certificateType < 0 || certificateType > 0xffff_ffffL) {
            throw new org.kmipkit.InvalidInputException("Certificate Type is outside uint32");
        }
        if (certificateValue == null || certificateValue.length == 0) {
            throw new org.kmipkit.InvalidInputException("Certificate Value must be non-empty");
        }
        var limits = org.kmipkit.ttlv.CodecLimits.defaults();
        TtlvStructure built = TtlvStructure.create();
        built = FluentTtlvSupport.appendValue(
                built, 0x0042_001D, org.kmipkit.ttlv.TtlvValue.Enumeration(certificateType), limits);
        built = FluentTtlvSupport.appendByteString(built, 0x0042_001E, certificateValue, limits);
        try {
            return certificate(built);
        } finally {
            built.close();
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.reprovision(certificateRequest, certificate));
    }
}
