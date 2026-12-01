package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ProcessRequest;

/** Fluent typed Process ({@code 0x3A}) request builder. */
public final class ProcessBuilder extends TypedOperationBuilder<ProcessBuilder> {
    private final byte[] correlationValue;

    ProcessBuilder(KmipClient client, byte[] correlationValue) {
        super(client);
        if (correlationValue == null) {
            throw new InvalidInputException("asynchronous correlation value is null");
        }
        this.correlationValue = Arrays.copyOf(correlationValue, correlationValue.length);
    }

    @Override
    protected ProcessBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        try (ProcessRequest request = ProcessRequest.create(correlationValue)) {
            return validated(ClientBatchItem.process(request));
        }
    }
}
