package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed Interop ({@code 0x34}) request builder. */
public final class InteropBuilder extends TypedOperationBuilder<InteropBuilder> {
    private final long interopFunction;
    private final byte[] interopIdentifier;

    InteropBuilder(KmipClient client, long interopFunction, byte[] interopIdentifier) {
        super(client);
        if (interopIdentifier == null) {
            throw new InvalidInputException("interop identifier is null");
        }
        this.interopFunction = unsigned32(interopFunction, "Interop Function");
        this.interopIdentifier = Arrays.copyOf(interopIdentifier, interopIdentifier.length);
    }

    @Override
    protected InteropBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.interop(interopFunction, interopIdentifier));
    }

    @Override
    public void close() {
        Arrays.fill(interopIdentifier, (byte) 0);
        super.close();
    }
}
