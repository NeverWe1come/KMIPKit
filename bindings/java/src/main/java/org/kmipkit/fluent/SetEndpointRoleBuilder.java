package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/**
 * Fluent typed Set Endpoint Role ({@code 0x32}) request builder.
 */
public final class SetEndpointRoleBuilder extends TypedOperationBuilder<SetEndpointRoleBuilder> {
    private final long endpointRole;

    SetEndpointRoleBuilder(KmipClient client, long endpointRole) {
        super(client);
        this.endpointRole = unsigned32(endpointRole, "Endpoint Role");
    }

    @Override
    protected SetEndpointRoleBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.setEndpointRole(endpointRole));
    }
}
