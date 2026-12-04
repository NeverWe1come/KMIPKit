package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;

/** Fluent typed Obtain Lease ({@code 0x10}) request builder. */
public final class ObtainLeaseBuilder extends TypedOperationBuilder<ObtainLeaseBuilder> {
    private UniqueIdentifier uniqueIdentifier;

    ObtainLeaseBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected ObtainLeaseBuilder self() {
        return this;
    }

    public ObtainLeaseBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        this.uniqueIdentifier = value;
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.obtainLease(uniqueIdentifier));
    }
}
