package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Set Constraints ({@code 0x37}) request builder. */
public final class SetConstraintsBuilder extends TypedOperationBuilder<SetConstraintsBuilder> {
    private TtlvStructure constraints;

    SetConstraintsBuilder(KmipClient client, TtlvStructure constraints) {
        super(client);
        if (constraints == null) {
            throw new InvalidInputException("constraints structure is null");
        }
        this.constraints = own(constraints.copy());
    }

    /** Adds a Constraint for the supplied object types. */
    public SetConstraintsBuilder addObjectTypeConstraint(long... codes) {
        return addConstraint(codes, java.util.List.of(), null);
    }

    /** Adds one Constraint with all its object selectors and optional attributes. */
    public SetConstraintsBuilder addConstraint(long[] objectTypes, java.util.List<String> objectGroups,
            org.kmipkit.extensions.AttributeSet attributes) {
        ensureOpen();
        TtlvStructure fields = TtlvStructure.create();
        try (TtlvStructure staged = constraints.copy()) {
            fields = FluentPayloadFields.appendEnums(fields, 0x420167, 0x420057, objectTypes);
            fields = FluentPayloadFields.appendGroups(fields, objectGroups);
            if (attributes != null) {
                try (TtlvStructure items = attributes.asItems()) {
                    fields = FluentPayloadFields.appendStructure(fields, 0x420125, items);
                }
            }
            TtlvStructure updated = FluentPayloadFields.appendStructure(staged, 0x420169, fields);
            discard(constraints);
            constraints = own(updated);
        } finally {
            fields.close();
        }
        return this;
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
