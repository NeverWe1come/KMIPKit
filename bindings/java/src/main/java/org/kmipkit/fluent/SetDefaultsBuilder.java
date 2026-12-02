package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Set Defaults ({@code 0x36}) request builder. */
public final class SetDefaultsBuilder extends TypedOperationBuilder<SetDefaultsBuilder> {
    private TtlvStructure defaultsInformation;

    SetDefaultsBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected SetDefaultsBuilder self() {
        return this;
    }

    public SetDefaultsBuilder defaultsInformation(TtlvStructure value) {
        this.defaultsInformation = replace(this.defaultsInformation, value);
        return this;
    }

    public SetDefaultsBuilder defaultsInformation(DefaultsInformationBuilder builder) {
        ensureOpen();
        if (builder == null) throw new org.kmipkit.InvalidInputException("Defaults Information builder cannot be null");
        try (TtlvStructure built = builder.build()) {
            return defaultsInformation(built);
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(defaultsInformation == null
                ? ClientBatchItem.setDefaults()
                : ClientBatchItem.setDefaults(defaultsInformation));
    }
}
