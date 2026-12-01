package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.PollRequest;

/** Fluent typed Poll ({@code 0x1A}) request builder. */
public final class PollBuilder extends TypedOperationBuilder<PollBuilder> {
    private final byte[] correlationValue;

    PollBuilder(KmipClient client, byte[] correlationValue) {
        super(client);
        if (correlationValue == null) {
            throw new InvalidInputException("asynchronous correlation value is null");
        }
        this.correlationValue = Arrays.copyOf(correlationValue, correlationValue.length);
    }

    @Override
    protected PollBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        try (PollRequest request = PollRequest.create(correlationValue)) {
            return validated(ClientBatchItem.poll(request));
        }
    }
}
