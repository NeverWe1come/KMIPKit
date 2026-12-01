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

    public ReProvisionBuilder certificate(TtlvStructure value) {
        this.certificate = replace(this.certificate, value);
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.reprovision(certificateRequest, certificate));
    }
}
