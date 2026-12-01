package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed Get Constraints ({@code 0x38}) request builder. */
public final class GetConstraintsBuilder extends TypedOperationBuilder<GetConstraintsBuilder> {
    GetConstraintsBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected GetConstraintsBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.getConstraints());
    }
}
