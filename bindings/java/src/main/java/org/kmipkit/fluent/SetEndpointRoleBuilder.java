package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/**
 * Fluent typed Set Endpoint Role ({@code 0x32}) request builder.
 *
 * <p>Note: {@code vendorIdentification} is a non-standard KMIPKit extension field.
 */
public final class SetEndpointRoleBuilder extends TypedOperationBuilder<SetEndpointRoleBuilder> {
    private final long endpointRole;
    private String vendorIdentification;

    SetEndpointRoleBuilder(KmipClient client, long endpointRole) {
        super(client);
        this.endpointRole = unsigned32(endpointRole, "Endpoint Role");
    }

    @Override
    protected SetEndpointRoleBuilder self() {
        return this;
    }

    public SetEndpointRoleBuilder vendorIdentification(String value) {
        ensureOpen();
        this.vendorIdentification = value;
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.setEndpointRole(endpointRole, vendorIdentification));
    }
}
