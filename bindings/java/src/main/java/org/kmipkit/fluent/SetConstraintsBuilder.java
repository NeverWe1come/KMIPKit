package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Set Constraints ({@code 0x37}) request builder. */
public final class SetConstraintsBuilder extends TypedOperationBuilder<SetConstraintsBuilder> {
    private TtlvStructure constraints;
    private boolean allowLegacyObjectGroups;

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
        return addConstraint(objectTypes, objectGroups, java.util.List.of(), attributes);
    }

    /** Adds one KMIP 3.0 Constraint using typed Group Link references ({@code Reference} / {@code NameReference}). */
    public SetConstraintsBuilder addGroupLinkConstraint(
            long[] objectTypes,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> groupLinks,
            org.kmipkit.extensions.AttributeSet attributes) {
        return addConstraint(objectTypes, java.util.List.of(), groupLinks, attributes);
    }

    /** Adds one Constraint with object types, legacy Object Groups, KMIP 3.0 Group Links and optional attributes. */
    public SetConstraintsBuilder addConstraint(
            long[] objectTypes,
            java.util.List<String> objectGroups,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> groupLinks,
            org.kmipkit.extensions.AttributeSet attributes) {
        ensureOpen();
        TtlvStructure fields = TtlvStructure.create();
        try (TtlvStructure staged = constraints.copy()) {
            fields = FluentPayloadFields.appendEnums(fields, 0x420167, 0x420057, objectTypes);
            fields = FluentPayloadFields.appendGroupsAndLinks(fields, objectGroups, groupLinks);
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

    /** Enables opt-in legacy KMIP 2.x {@code Object Group} compatibility in KMIP 3.0. */
    public SetConstraintsBuilder allowLegacyObjectGroups(boolean allow) {
        ensureOpen();
        this.allowLegacyObjectGroups = allow;
        return this;
    }

    /** Enables opt-in legacy KMIP 2.x {@code Object Group} compatibility in KMIP 3.0. */
    public SetConstraintsBuilder allowLegacyObjectGroups() {
        return allowLegacyObjectGroups(true);
    }

    @Override
    protected SetConstraintsBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validatedKmip30(ClientBatchItem.setConstraints(constraints), allowLegacyObjectGroups);
    }
}
