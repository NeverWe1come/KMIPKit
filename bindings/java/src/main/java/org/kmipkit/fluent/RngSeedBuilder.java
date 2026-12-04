package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed RNG Seed ({@code 0x26}) request builder. */
public final class RngSeedBuilder extends TypedOperationBuilder<RngSeedBuilder> {
    private final byte[] data;

    RngSeedBuilder(KmipClient client, byte[] data) {
        super(client);
        if (data == null) throw new InvalidInputException("seed data is null");
        this.data = Arrays.copyOf(data, data.length);
    }

    @Override
    protected RngSeedBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.rngSeed(data));
    }

    @Override
    public void close() {
        Arrays.fill(data, (byte) 0);
        super.close();
    }
}
