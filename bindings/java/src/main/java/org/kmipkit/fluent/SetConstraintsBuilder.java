package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Set Constraints ({@code 0x37}) request builder. */
public final class SetConstraintsBuilder extends TypedOperationBuilder<SetConstraintsBuilder> {
    private final TtlvStructure constraints;

    SetConstraintsBuilder(KmipClient client, TtlvStructure constraints) {
        super(client);
        if (constraints == null) {
            throw new InvalidInputException("constraints structure is null");
        }
        this.constraints = own(constraints.copy());
    }

    @Override
    protected SetConstraintsBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.setConstraints(constraints));
    }
}
