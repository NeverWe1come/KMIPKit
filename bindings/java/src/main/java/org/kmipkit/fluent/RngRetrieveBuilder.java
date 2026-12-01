package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed RNG Retrieve ({@code 0x25}) request builder. */
public final class RngRetrieveBuilder extends TypedOperationBuilder<RngRetrieveBuilder> {
    private final int dataLength;

    RngRetrieveBuilder(KmipClient client, int dataLength) {
        super(client);
        this.dataLength = dataLength;
    }

    @Override
    protected RngRetrieveBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.rngRetrieve(dataLength));
    }
}
