package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.PollRequest;

/** Fluent typed Poll ({@code 0x1A}) request builder. */
public final class PollBuilder extends TypedOperationBuilder<PollBuilder> {
    private final byte[] correlationValue;
    private Long originalOperation;

    PollBuilder(KmipClient client, byte[] correlationValue) {
        super(client);
        if (correlationValue == null) {
            throw new InvalidInputException("asynchronous correlation value is null");
        }
        this.correlationValue = Arrays.copyOf(correlationValue, correlationValue.length);
    }

    /**
     * Sets the expected original KMIP operation code for validating terminal
     * Poll responses when polling an external correlation value.
     */
    public PollBuilder originalOperation(long operation) {
        ensureOpen();
        if (operation < 0 || operation > 0xFFFF_FFFFL) {
            throw new InvalidInputException("originalOperation must be an unsigned 32-bit integer");
        }
        this.originalOperation = operation;
        return this;
    }

    @Override
    protected PollBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        try (PollRequest request = originalOperation == null
                ? PollRequest.create(correlationValue)
                : PollRequest.create(correlationValue, originalOperation)) {
            return validated(ClientBatchItem.poll(request));
        }
    }
}
