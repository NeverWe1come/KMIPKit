package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Logout ({@code 0x2E}) request builder. */
public final class LogoutBuilder extends TypedOperationBuilder<LogoutBuilder> {
    private final TtlvStructure ticket;

    LogoutBuilder(KmipClient client, TtlvStructure ticket) {
        super(client);
        if (ticket == null) {
            throw new InvalidInputException("ticket structure is null");
        }
        this.ticket = own(ticket.copy());
    }

    @Override
    protected LogoutBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.logout(ticket));
    }
}
