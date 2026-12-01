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

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(defaultsInformation == null
                ? ClientBatchItem.setDefaults()
                : ClientBatchItem.setDefaults(defaultsInformation));
    }
}
