package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.CancelRequest;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed Cancel ({@code 0x19}) request builder. */
public final class CancelBuilder extends TypedOperationBuilder<CancelBuilder> {
    private final byte[] correlationValue;

    CancelBuilder(KmipClient client, byte[] correlationValue) {
        super(client);
        if (correlationValue == null) {
            throw new InvalidInputException("asynchronous correlation value is null");
        }
        this.correlationValue = Arrays.copyOf(correlationValue, correlationValue.length);
    }

    @Override
    protected CancelBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        try (CancelRequest request = CancelRequest.create(correlationValue)) {
            return validated(ClientBatchItem.cancel(request));
        }
    }
}
